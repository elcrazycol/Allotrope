//! L3 / TUN support: platform TUN devices, interface/route helpers and the
//! exit-side L3 router.
//!
//! Current platforms: macOS (`utun` via `SYSPROTO_CONTROL`) and Linux
//! (`/dev/net/tun`, `IFF_TUN | IFF_NO_PI`). Windows (Wintun) and Android
//! (`VpnService`) are the next clients and share the same L3 data plane.
//!
//! The L3 data plane sends raw IPv4 packets as ATP datagrams on flow id 0
//! (`L3_FLOW_ID`). The exit side injects client packets into a server TUN and
//! routes replies from the TUN back to the session that owns the packet's
//! destination (learned from the client's source IP).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, Mutex};

#[cfg(windows)]
#[path = "tun_windows.rs"]
mod windows_impl;
use crate::node::{L3FecConfig, NodeHandle};
#[cfg(windows)]
pub use windows_impl::{
    add_route, configure_interface, ensure_server_bypass, open_tun, remove_route, TunDevice,
    TunReader, TunWriter,
};

#[cfg(unix)]
const UTUN_HEADER_LEN: usize = 4;
const PKT_BUF_LEN: usize = 65536;

#[cfg(unix)]
#[allow(dead_code)] // LinuxTun is constructed only on Linux builds
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TunKind {
    Utun,
    LinuxTun,
}

#[cfg(unix)]
/// Convert a raw fd into a non-blocking `AsyncFd` shared by reader/writer.
fn make_handle(fd: libc::c_int) -> io::Result<Arc<AsyncFd<OwnedFd>>> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        let owned = OwnedFd::from_raw_fd(fd);
        // SAFETY: `OwnedFd` owns a valid descriptor that stays open while
        // registered with the reactor and is unregistered on drop.
        let handle = AsyncFd::register(owned)?;
        Ok(Arc::new(handle))
    }
}

#[cfg(unix)]
/// Opened TUN device (Unix). `split()` yields independent reader/writer halves.
pub struct TunDevice {
    name: String,
    handle: Arc<AsyncFd<OwnedFd>>,
    kind: TunKind,
}

#[cfg(unix)]
/// Reader half of a TUN device.
pub struct TunReader {
    handle: Arc<AsyncFd<OwnedFd>>,
    kind: TunKind,
}

#[cfg(unix)]
/// Writer half of a TUN device.
pub struct TunWriter {
    handle: Arc<AsyncFd<OwnedFd>>,
    kind: TunKind,
}

#[cfg(unix)]
impl TunDevice {
    /// Wrap an already-open raw-IP TUN descriptor (Android `VpnService` fd).
    /// The descriptor is duplicated, so the caller keeps ownership of `fd`.
    #[cfg(unix)]
    pub fn from_fd(fd: libc::c_int, name: &str) -> io::Result<TunDevice> {
        let dup = unsafe { libc::dup(fd) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        let handle = make_handle(dup)?;
        Ok(TunDevice {
            name: name.to_string(),
            handle,
            kind: TunKind::LinuxTun,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn split(self) -> (TunReader, TunWriter) {
        (
            TunReader {
                handle: Arc::clone(&self.handle),
                kind: self.kind,
            },
            TunWriter {
                handle: self.handle,
                kind: self.kind,
            },
        )
    }
}

#[cfg(unix)]
impl TunReader {
    /// Read one IP packet (without any platform-specific framing).
    pub async fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.kind {
            TunKind::Utun => {
                let mut raw = vec![0u8; UTUN_HEADER_LEN + buf.len()];
                loop {
                    let mut guard = self.handle.readable().await?;
                    let ptr = raw.as_mut_ptr();
                    let len = raw.len();
                    let res = guard.try_io(|inner| {
                        let fd = inner.get_ref().as_raw_fd();
                        let n = unsafe { libc::read(fd, ptr as *mut libc::c_void, len) };
                        if n < 0 {
                            Err(io::Error::last_os_error())
                        } else {
                            Ok(n as usize)
                        }
                    });
                    match res {
                        Ok(Ok(0)) => return Ok(0),
                        Ok(Ok(n)) => {
                            let payload = utun_strip(&raw[..n])?;
                            if payload.len() > buf.len() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "TUN packet does not fit into buffer",
                                ));
                            }
                            buf[..payload.len()].copy_from_slice(payload);
                            return Ok(payload.len());
                        }
                        Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Ok(Err(e)) => return Err(e),
                        Err(_) => continue,
                    }
                }
            }
            TunKind::LinuxTun => loop {
                let mut guard = self.handle.readable().await?;
                let ptr = buf.as_mut_ptr();
                let len = buf.len();
                let res = guard.try_io(|inner| {
                    let fd = inner.get_ref().as_raw_fd();
                    let n = unsafe { libc::read(fd, ptr as *mut libc::c_void, len) };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                });
                match res {
                    Ok(Ok(0)) => return Ok(0),
                    Ok(Ok(n)) => return Ok(n),
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => continue,
                }
            },
        }
    }
}

#[cfg(unix)]
impl TunWriter {
    /// Write one IP packet (adds platform-specific framing when required).
    pub async fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() {
            return Ok(());
        }
        match self.kind {
            TunKind::Utun => {
                let framed = utun_wrap(packet);
                self.write_raw(&framed).await
            }
            TunKind::LinuxTun => self.write_raw(packet).await,
        }
    }

    async fn write_raw(&self, data: &[u8]) -> io::Result<()> {
        loop {
            let mut guard = self.handle.writable().await?;
            let ptr = data.as_ptr();
            let len = data.len();
            let res = guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                let n = unsafe { libc::write(fd, ptr as *const libc::c_void, len) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match res {
                Ok(Ok(n)) if n == len => return Ok(()),
                Ok(Ok(_)) => {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "short TUN write"));
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Err(_) => continue,
            }
        }
    }
}

#[cfg(unix)]
/// Strip the 4-byte address-family header that macOS `utun` prepends to packets.
fn utun_strip(raw: &[u8]) -> io::Result<&[u8]> {
    if raw.len() < UTUN_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short utun packet",
        ));
    }
    Ok(&raw[UTUN_HEADER_LEN..])
}

#[cfg(unix)]
/// Prepend the 4-byte address-family header expected by macOS `utun`.
fn utun_wrap(packet: &[u8]) -> Vec<u8> {
    let family: u32 = match packet.first().map(|b| b >> 4) {
        Some(6) => libc::AF_INET6 as u32,
        _ => libc::AF_INET as u32,
    };
    let mut out = Vec::with_capacity(UTUN_HEADER_LEN + packet.len());
    out.extend_from_slice(&family.to_be_bytes());
    out.extend_from_slice(packet);
    out
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::ffi::CStr;

    const PF_SYSTEM: libc::c_int = 32;
    const AF_SYSTEM: u8 = 32;
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [libc::c_char; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    pub fn open_tun() -> io::Result<TunDevice> {
        unsafe {
            let fd = libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut info = CtlInfo {
                ctl_id: 0,
                ctl_name: [0; 96],
            };
            for (i, b) in b"com.apple.net.utun_control".iter().enumerate() {
                info.ctl_name[i] = *b as libc::c_char;
            }
            if libc::ioctl(fd, CTLIOCGINFO, &mut info) < 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }

            let mut connected = false;
            for unit in 1u32..=255 {
                let addr = SockaddrCtl {
                    sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
                    sc_family: AF_SYSTEM,
                    ss_sysaddr: AF_SYS_CONTROL,
                    sc_id: info.ctl_id,
                    sc_unit: unit,
                    sc_reserved: [0; 5],
                };
                let rc = libc::connect(
                    fd,
                    &addr as *const SockaddrCtl as *const libc::sockaddr,
                    std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
                );
                if rc == 0 {
                    connected = true;
                    break;
                }
            }
            if !connected {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }

            let mut ifname = [0u8; 64];
            let mut len = ifname.len() as libc::socklen_t;
            if libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                ifname.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            ) < 0
            {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }
            let name = CStr::from_ptr(ifname.as_ptr() as *const libc::c_char)
                .to_string_lossy()
                .into_owned();

            let handle = make_handle(fd)?;
            Ok(TunDevice {
                name,
                handle,
                kind: TunKind::Utun,
            })
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    #[repr(C)]
    struct IfReq {
        ifr_name: [libc::c_char; 16],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    pub fn open_tun() -> io::Result<TunDevice> {
        unsafe {
            let fd = libc::open(
                b"/dev/net/tun\0".as_ptr() as *const libc::c_char,
                libc::O_RDWR,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut req = IfReq {
                ifr_name: [0; 16],
                ifr_flags: IFF_TUN | IFF_NO_PI,
                _pad: [0; 22],
            };
            let mut chosen: Option<String> = None;
            for idx in 0..16u8 {
                req.ifr_name = [0; 16];
                let candidate = format!("atp{idx}");
                for (i, b) in candidate.as_bytes().iter().enumerate() {
                    req.ifr_name[i] = *b as libc::c_char;
                }
                if libc::ioctl(fd, TUNSETIFF as _, &mut req) >= 0 {
                    chosen = Some(candidate);
                    break;
                }
            }
            let name = match chosen {
                Some(name) => name,
                None => {
                    let err = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(err);
                }
            };
            let handle = make_handle(fd)?;
            Ok(TunDevice {
                name,
                handle,
                kind: TunKind::LinuxTun,
            })
        }
    }
}

/// Open the platform TUN device (macOS/Linux; Windows Wintun is re-exported
/// from [`windows_impl`]). Requires root / administrator / CAP_NET_ADMIN.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn open_tun() -> io::Result<TunDevice> {
    platform::open_tun()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_command(program: &str, args: &[String]) -> io::Result<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("failed to run {program}: {e}")))?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Parse an IPv4 CIDR ("10.7.0.0/24", "0.0.0.0/1") or "default". A bare IP is
/// treated as /32. Returns `(network, netmask, prefix_len)`.
pub fn parse_cidr(input: &str) -> io::Result<(Ipv4Addr, Ipv4Addr, u8)> {
    let trimmed = input.trim();
    let s = if trimmed.eq_ignore_ascii_case("default") {
        "0.0.0.0/0"
    } else {
        trimmed
    };
    let (ip_str, prefix) = match s.split_once('/') {
        Some((ip, prefix)) => (
            ip,
            prefix
                .parse::<u8>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad CIDR prefix"))?,
        ),
        None => (s, 32),
    };
    if prefix > 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "CIDR prefix must be <= 32",
        ));
    }
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad IPv4 address"))?;
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    Ok((network, Ipv4Addr::from(mask), prefix))
}

#[allow(dead_code)] // used by the Linux interface configuration path
fn netmask_to_prefix(netmask: &str) -> io::Result<u8> {
    let mask: Ipv4Addr = netmask
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad netmask"))?;
    let bits = u32::from(mask);
    let ones = bits.count_ones() as u8;
    let expected = if ones == 0 {
        0u32
    } else {
        u32::MAX << (32 - ones)
    };
    if bits != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "netmask is not contiguous",
        ));
    }
    Ok(ones)
}

/// Configure a freshly opened TUN interface (address, MTU, UP).
#[cfg(target_os = "macos")]
pub fn configure_interface(
    name: &str,
    local: Ipv4Addr,
    peer: Option<Ipv4Addr>,
    netmask: &str,
    mtu: u16,
) -> io::Result<()> {
    let peer = peer.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "utun requires a peer address (--peer / --tun-peer)",
        )
    })?;
    run_command(
        "/sbin/ifconfig",
        &[
            name.to_string(),
            "inet".to_string(),
            local.to_string(),
            peer.to_string(),
            "netmask".to_string(),
            netmask.to_string(),
            "mtu".to_string(),
            mtu.to_string(),
            "up".to_string(),
        ],
    )?;
    Ok(())
}

/// Configure a freshly opened TUN interface (address, MTU, UP).
#[cfg(target_os = "linux")]
pub fn configure_interface(
    name: &str,
    local: Ipv4Addr,
    _peer: Option<Ipv4Addr>,
    netmask: &str,
    mtu: u16,
) -> io::Result<()> {
    let prefix = netmask_to_prefix(netmask)?;
    run_command(
        "ip",
        &[
            "addr".to_string(),
            "add".to_string(),
            format!("{local}/{prefix}"),
            "dev".to_string(),
            name.to_string(),
        ],
    )?;
    run_command(
        "ip",
        &[
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            name.to_string(),
            "mtu".to_string(),
            mtu.to_string(),
            "up".to_string(),
        ],
    )?;
    Ok(())
}

/// Add a route for `cidr` via the TUN interface.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn add_route(name: &str, cidr: &str) -> io::Result<()> {
    let (network, mask, prefix) = parse_cidr(cidr)?;
    #[cfg(target_os = "macos")]
    {
        if prefix == 32 {
            run_command(
                "/sbin/route",
                &[
                    "-n".to_string(),
                    "add".to_string(),
                    "-host".to_string(),
                    network.to_string(),
                    "-interface".to_string(),
                    name.to_string(),
                ],
            )?;
        } else {
            run_command(
                "/sbin/route",
                &[
                    "-n".to_string(),
                    "add".to_string(),
                    "-net".to_string(),
                    network.to_string(),
                    "-netmask".to_string(),
                    mask.to_string(),
                    "-interface".to_string(),
                    name.to_string(),
                ],
            )?;
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        run_command(
            "ip",
            &[
                "route".to_string(),
                "add".to_string(),
                format!("{network}/{prefix}"),
                "dev".to_string(),
                name.to_string(),
            ],
        )?;
        Ok(())
    }
}

/// Install a host route for the server IP via the current physical default
/// gateway so the carrier traffic never enters our own TUN. Any stale /32
/// route (e.g. left from another network) is replaced and the result is
/// verified. Refuses to continue if the default route already points into
/// another VPN/TUN interface.
#[cfg(target_os = "macos")]
fn is_virtual_interface(iface: &str) -> bool {
    iface.starts_with("utun")
        || iface.starts_with("ipsec")
        || iface.starts_with("ppp")
        || iface.starts_with("gif")
        || iface.starts_with("stf")
}

#[cfg(target_os = "macos")]
fn parse_route_fields(out: &str) -> (Option<String>, Option<String>) {
    let mut gateway = None;
    let mut interface = None;
    for line in out.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("gateway:") {
            gateway = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("interface:") {
            interface = Some(v.trim().to_string());
        }
    }
    (gateway, interface)
}

/// Physical interface carrying the real default route. Unlike `route get
/// default`, this keeps working when another VPN/TUN (Mihomo, Amnezia, etc.)
/// has installed its own global default route: we scan the routing table for
/// the remaining physical default instead of giving up.
#[cfg(target_os = "macos")]
pub fn physical_default_interface() -> Option<String> {
    if let Ok(def) = run_command(
        "/sbin/route",
        &["-n".into(), "get".into(), "default".into()],
    ) {
        if let (_, Some(iface)) = parse_route_fields(&def) {
            if !is_virtual_interface(&iface) {
                return Some(iface);
            }
        }
    }
    let table = run_command(
        "/usr/sbin/netstat",
        &["-rn".into(), "-f".into(), "inet".into()],
    )
    .ok()?;
    for line in table.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.first().copied() == Some("default")
            && cols.len() >= 4
            && !is_virtual_interface(cols[3])
        {
            return Some(cols[3].to_string());
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn physical_default_route() -> Option<(Option<String>, String)> {
    if let Ok(def) = run_command(
        "/sbin/route",
        &["-n".into(), "get".into(), "default".into()],
    ) {
        let (gw, iface) = parse_route_fields(&def);
        if let Some(iface) = iface {
            if !is_virtual_interface(&iface) {
                let gw = gw.filter(|g| g.parse::<Ipv4Addr>().is_ok());
                return Some((gw, iface));
            }
        }
    }
    let table = run_command(
        "/usr/sbin/netstat",
        &["-rn".into(), "-f".into(), "inet".into()],
    )
    .ok()?;
    for line in table.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.first().copied() == Some("default")
            && cols.len() >= 4
            && !is_virtual_interface(cols[3])
        {
            let gw = if cols[1].parse::<Ipv4Addr>().is_ok() {
                Some(cols[1].to_string())
            } else {
                None
            };
            return Some((gw, cols[3].to_string()));
        }
    }
    None
}

/// Install a host route for the server IP, scoped to the physical interface
/// (`-ifscope en0`). This keeps carrier/probe sockets that are pinned to the
/// physical interface working after our own TUN adds 0.0.0.0/1 and
/// 128.0.0.0/1 routes, even when no other VPN is present and the physical
/// default route is not itself marked IFSCOPE. Any stale unscoped or scoped
/// /32 route is removed first.
#[cfg(target_os = "macos")]
pub fn ensure_server_bypass(server_ip: Ipv4Addr) -> io::Result<()> {
    let ip = server_ip.to_string();
    let route = "/sbin/route";
    let (gw, iface) = physical_default_route().ok_or_else(|| {
        io::Error::other("no physical default route found (is Wi-Fi/Ethernet connected?)")
    })?;
    let _ = run_command(
        route,
        &["-n".into(), "delete".into(), "-host".into(), ip.clone()],
    );
    let _ = run_command(
        route,
        &[
            "-n".into(),
            "delete".into(),
            "-host".into(),
            "-ifscope".into(),
            iface.clone(),
            ip.clone(),
        ],
    );
    let mut installed = false;
    if let Some(gw) = gw {
        if run_command(
            route,
            &[
                "-n".into(),
                "add".into(),
                "-host".into(),
                "-ifscope".into(),
                iface.clone(),
                ip.clone(),
                gw,
            ],
        )
        .is_ok()
        {
            installed = true;
        }
    }
    if !installed {
        // Point-to-point / no gateway: let the kernel pick the interface link.
        run_command(
            route,
            &[
                "-n".into(),
                "add".into(),
                "-host".into(),
                "-ifscope".into(),
                iface.clone(),
                ip.clone(),
                "-interface".into(),
                iface.clone(),
            ],
        )
        .map_err(|e| {
            io::Error::other(format!(
                "cannot add scoped bypass route for {ip} via {iface}: {e}"
            ))
        })?;
    }
    Ok(())
}

/// Best-effort removal of a host bypass route when a session ends.
#[cfg(target_os = "macos")]
pub fn remove_server_bypass(server_ip: Ipv4Addr) {
    let ip = server_ip.to_string();
    let route = "/sbin/route";
    let _ = run_command(
        route,
        &["-n".into(), "delete".into(), "-host".into(), ip.clone()],
    );
    if let Some(iface) = physical_default_interface() {
        let _ = run_command(
            route,
            &[
                "-n".into(),
                "delete".into(),
                "-host".into(),
                "-ifscope".into(),
                iface,
                ip,
            ],
        );
    }
}

#[cfg(target_os = "linux")]
pub fn remove_server_bypass(_server_ip: Ipv4Addr) {}

#[cfg(target_os = "linux")]
pub fn ensure_server_bypass(server_ip: Ipv4Addr) -> io::Result<()> {
    let ip = server_ip.to_string();
    let is_virtual = |iface: &str| {
        iface.starts_with("tun")
            || iface.starts_with("tap")
            || iface.starts_with("atp")
            || iface.starts_with("wg")
            || iface.starts_with("tailscale")
    };
    let parse_route = |out: &str| -> (Option<String>, Option<String>) {
        let tokens: Vec<&str> = out.split_whitespace().collect();
        let mut via = None;
        let mut dev = None;
        for (i, t) in tokens.iter().enumerate() {
            if *t == "via" {
                via = tokens.get(i + 1).map(|s| s.to_string());
            } else if *t == "dev" {
                dev = tokens.get(i + 1).map(|s| s.to_string());
            }
        }
        (via, dev)
    };

    let def_out = run_command("ip", &["route".into(), "show".into(), "default".into()])?;
    let def_line = def_out
        .lines()
        .next()
        .ok_or_else(|| io::Error::other("no default route"))?;
    let (def_gw, def_dev) = parse_route(def_line);
    let def_dev = def_dev.ok_or_else(|| io::Error::other("default route has no dev"))?;
    if is_virtual(&def_dev) {
        return Err(io::Error::other(format!(
            "default route goes through {def_dev} (another VPN/TUN is active); disable it before `atp tun`"
        )));
    }

    let mut target_dev = def_dev;
    let mut target_gw = def_gw;
    if let Ok(cur) = run_command("ip", &["route".into(), "get".into(), ip.clone()]) {
        let (gw, dev) = parse_route(&cur);
        if let Some(dev) = dev {
            if !is_virtual(&dev) {
                target_dev = dev;
                if gw.is_some() {
                    target_gw = gw;
                }
            }
        }
    }

    let mut args = vec![
        "route".to_string(),
        "replace".to_string(),
        format!("{ip}/32"),
    ];
    if let Some(gw) = &target_gw {
        if !gw.is_empty() {
            args.push("via".into());
            args.push(gw.clone());
        }
    }
    args.push("dev".into());
    args.push(target_dev.clone());
    run_command("ip", &args).map_err(|e| {
        io::Error::other(format!(
            "cannot add bypass route for {ip} via {target_dev}: {e}"
        ))
    })?;

    let check = run_command("ip", &["route".into(), "get".into(), ip.clone()])?;
    let (_, check_dev) = parse_route(&check);
    if check_dev.as_deref() != Some(target_dev.as_str()) {
        return Err(io::Error::other(format!(
            "bypass route for {ip} resolved via {:?}, expected {target_dev}",
            check_dev
        )));
    }
    Ok(())
}

/// Remove a route previously added by [`add_route`] (best effort cleanup).
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn remove_route(name: &str, cidr: &str) -> io::Result<()> {
    let (network, mask, prefix) = parse_cidr(cidr)?;
    #[cfg(target_os = "macos")]
    {
        if prefix == 32 {
            run_command(
                "/sbin/route",
                &[
                    "-n".into(),
                    "delete".into(),
                    "-host".into(),
                    network.to_string(),
                    "-interface".into(),
                    name.to_string(),
                ],
            )?;
        } else {
            run_command(
                "/sbin/route",
                &[
                    "-n".into(),
                    "delete".into(),
                    "-net".into(),
                    network.to_string(),
                    "-netmask".into(),
                    mask.to_string(),
                    "-interface".into(),
                    name.to_string(),
                ],
            )?;
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        run_command(
            "ip",
            &[
                "route".into(),
                "del".into(),
                format!("{network}/{prefix}"),
                "dev".into(),
                name.to_string(),
            ],
        )?;
        Ok(())
    }
}

/// Fallback TUN open for platforms without a native backend yet (e.g. the
/// Android build links the shared library for its VpnService fd path only).
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub fn open_tun() -> io::Result<TunDevice> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN is not implemented on this platform",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub fn configure_interface(
    _name: &str,
    _local: Ipv4Addr,
    _peer: Option<Ipv4Addr>,
    _netmask: &str,
    _mtu: u16,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface configuration is not implemented on this platform yet",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub fn add_route(_name: &str, _cidr: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "routes are not implemented on this platform yet",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub fn ensure_server_bypass(_server_ip: Ipv4Addr) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "server bypass route is not implemented on this platform yet",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub fn remove_route(_name: &str, _cidr: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "routes are not implemented on this platform yet",
    ))
}

/// Extract the IPv4 source address from a raw IP packet.
pub fn ipv4_src(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ))
}

/// Extract the IPv4 destination address from a raw IP packet.
pub fn ipv4_dst(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ))
}

// ---------------------------------------------------------------------------
// Exit-side L3 router
// ---------------------------------------------------------------------------

/// Exit node TUN plus routing state. Client packets read from tunnel sessions
/// are written into this TUN; packets read from the TUN are dispatched to the
/// session that owns their destination IP (learned from the client's source IP).
pub struct ExitL3 {
    pub ifname: String,
    pub l3_fec: Option<L3FecConfig>,
    hub: Arc<Mutex<HashMap<IpAddr, mpsc::UnboundedSender<Vec<u8>>>>>,
    tun_writer: Arc<Mutex<TunWriter>>,
}

impl ExitL3 {
    /// Open and configure the exit TUN interface.
    pub fn start(
        local: Ipv4Addr,
        peer: Option<Ipv4Addr>,
        netmask: &str,
        mtu: u16,
        l3_fec: Option<L3FecConfig>,
    ) -> io::Result<Self> {
        let dev = open_tun()?;
        configure_interface(dev.name(), local, peer, netmask, mtu)?;
        let ifname = dev.name().to_string();
        let (mut reader, writer) = dev.split();
        let hub: Arc<Mutex<HashMap<IpAddr, mpsc::UnboundedSender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let hub_task = Arc::clone(&hub);
        tokio::spawn(async move {
            let mut buf = vec![0u8; PKT_BUF_LEN];
            loop {
                match reader.read_packet(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let packet = &buf[..n];
                        let debug = std::env::var_os("ATP_L3_DEBUG").is_some();
                        if debug {
                            eprintln!(
                                "exit: TUN read {n} bytes src={:?} dst={:?}",
                                ipv4_src(packet),
                                ipv4_dst(packet)
                            );
                        }
                        if let Some(dst) = ipv4_dst(packet) {
                            let tx = hub_task.lock().await.get(&IpAddr::V4(dst)).cloned();
                            if let Some(tx) = tx {
                                let _ = tx.send(packet.to_vec());
                            } else if debug {
                                eprintln!("exit: no session for dst {dst}");
                            }
                        }
                    }
                    Err(e) => {
                        if std::env::var_os("ATP_L3_DEBUG").is_some() {
                            eprintln!("exit: TUN read error: {e}");
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        });
        Ok(Self {
            ifname,
            l3_fec,
            hub,
            tun_writer: Arc::new(Mutex::new(writer)),
        })
    }

    /// Attach one established session's Node to the exit router.
    ///
    /// `tunnel_packets` is the receiving side of the Node's `l3_out` channel:
    /// packets coming from the client are written to the exit TUN, while
    /// packets from the TUN destined to that client are queued via
    /// `NodeHandle::send_ip` towards the client.
    pub fn attach_session(
        &self,
        node: NodeHandle,
        mut tunnel_packets: mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let (os_tx, mut os_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(packet) = os_rx.recv().await {
                if node.send_ip(packet).await.is_err() {
                    break;
                }
            }
        });

        let hub = Arc::clone(&self.hub);
        let tun_writer = Arc::clone(&self.tun_writer);
        tokio::spawn(async move {
            let mut learned: Option<IpAddr> = None;
            while let Some(packet) = tunnel_packets.recv().await {
                let debug = std::env::var_os("ATP_L3_DEBUG").is_some();
                if debug {
                    eprintln!(
                        "exit: tunnel -> TUN {} bytes src={:?} dst={:?}",
                        packet.len(),
                        ipv4_src(&packet),
                        ipv4_dst(&packet)
                    );
                }
                if let Some(src) = ipv4_src(&packet) {
                    let ip = IpAddr::V4(src);
                    if learned != Some(ip) {
                        hub.lock().await.insert(ip, os_tx.clone());
                        learned = Some(ip);
                    }
                }
                let mut writer = tun_writer.lock().await;
                if let Err(e) = writer.write_packet(&packet).await {
                    eprintln!("exit: TUN write failed: {e}");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parsing() {
        let (net, mask, prefix) = parse_cidr("0.0.0.0/1").unwrap();
        assert_eq!(net, Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(mask, Ipv4Addr::new(128, 0, 0, 0));
        assert_eq!(prefix, 1);

        let (net, mask, _) = parse_cidr("128.0.0.0/1").unwrap();
        assert_eq!(net, Ipv4Addr::new(128, 0, 0, 0));
        assert_eq!(mask, Ipv4Addr::new(128, 0, 0, 0));

        let (net, mask, _) = parse_cidr("10.7.0.55/24").unwrap();
        assert_eq!(net, Ipv4Addr::new(10, 7, 0, 0));
        assert_eq!(mask, Ipv4Addr::new(255, 255, 255, 0));

        let (net, mask, prefix) = parse_cidr("default").unwrap();
        assert_eq!(net, Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(mask, Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(prefix, 0);

        let (net, mask, prefix) = parse_cidr("203.0.113.9").unwrap();
        assert_eq!(net, Ipv4Addr::new(203, 0, 113, 9));
        assert_eq!(mask, Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(prefix, 32);

        assert!(parse_cidr("10.0.0.0/33").is_err());
        assert!(parse_cidr("not-an-ip/24").is_err());
    }

    #[test]
    fn netmask_prefix_conversion() {
        assert_eq!(netmask_to_prefix("255.255.255.0").unwrap(), 24);
        assert_eq!(netmask_to_prefix("255.255.255.255").unwrap(), 32);
        assert_eq!(netmask_to_prefix("0.0.0.0").unwrap(), 0);
        assert!(netmask_to_prefix("255.0.255.0").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn utun_framing_roundtrip() {
        let mut v4 = vec![0x45u8; 20];
        v4[0] = 0x45;
        let framed = utun_wrap(&v4);
        assert_eq!(&framed[..4], &(libc::AF_INET as u32).to_be_bytes());
        assert_eq!(utun_strip(&framed).unwrap(), &v4[..]);

        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        let framed = utun_wrap(&v6);
        assert_eq!(&framed[..4], &(libc::AF_INET6 as u32).to_be_bytes());

        assert!(utun_strip(&[0, 1, 2]).is_err());
    }

    #[test]
    fn ipv4_address_extraction() {
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45;
        pkt[12..16].copy_from_slice(&[10, 7, 0, 2]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        assert_eq!(ipv4_src(&pkt), Some(Ipv4Addr::new(10, 7, 0, 2)));
        assert_eq!(ipv4_dst(&pkt), Some(Ipv4Addr::new(1, 1, 1, 1)));

        pkt[0] = 0x60; // IPv6
        assert!(ipv4_src(&pkt).is_none());
        assert!(ipv4_dst(&pkt).is_none());
        assert!(ipv4_src(&[0x45; 10]).is_none());
    }
}
