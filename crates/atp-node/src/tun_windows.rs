//! Windows TUN backend built on Wintun (`wintun.dll`) plus PowerShell-based
//! interface, route and DNS configuration.
//!
//! Wintun exposes a packet ring with blocking event-based waits. We bridge it
//! to the async [`TunReader`]/[`TunWriter`] API with two dedicated OS threads
//! and Tokio channels so the L3 data plane code stays shared with
//! macOS/Linux/Android.

use std::ffi::{c_void, CString};
use std::io;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::mpsc;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_HANDLE_EOF, ERROR_NO_MORE_ITEMS, HANDLE,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ADAPTER_NAME: &str = "Allotrope";
const SESSION_RING_CAPACITY: u32 = 0x40_0000;
const ERROR_BUFFER_OVERFLOW: u32 = 111;

type CreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> *mut c_void;
type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> *mut c_void;
type CloseAdapterFn = unsafe extern "system" fn(*mut c_void);
type StartSessionFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
type EndSessionFn = unsafe extern "system" fn(*mut c_void);
type GetReadWaitEventFn = unsafe extern "system" fn(*mut c_void) -> HANDLE;
type ReceivePacketFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8;
type ReleaseReceivePacketFn = unsafe extern "system" fn(*mut c_void, *const u8);
type AllocateSendPacketFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
type SendPacketFn = unsafe extern "system" fn(*mut c_void, *const u8);

struct WintunApi {
    create_adapter: CreateAdapterFn,
    open_adapter: OpenAdapterFn,
    close_adapter: CloseAdapterFn,
    start_session: StartSessionFn,
    end_session: EndSessionFn,
    get_read_wait_event: GetReadWaitEventFn,
    receive_packet: ReceivePacketFn,
    release_receive_packet: ReleaseReceivePacketFn,
    allocate_send_packet: AllocateSendPacketFn,
    send_packet: SendPacketFn,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn load_symbol<T: Copy>(module: isize, name: &str) -> io::Result<T> {
    let c_name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "symbol name contains NUL"))?;
    let Some(proc) = GetProcAddress(module, c_name.as_ptr() as *const u8) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("wintun.dll does not export {name}"),
        ));
    };
    Ok(std::mem::transmute_copy(&proc))
}

fn load_wintun() -> io::Result<WintunApi> {
    let mut candidates: Vec<Vec<u16>> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let dll = dir.join("wintun.dll");
            if dll.is_file() {
                candidates.push(wide(&dll.to_string_lossy()));
            }
        }
    }
    candidates.push(wide("wintun.dll"));
    let mut module: isize = 0;
    for path in &candidates {
        let loaded = unsafe { LoadLibraryW(path.as_ptr()) };
        if loaded != 0 {
            module = loaded;
            break;
        }
    }
    if module == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "cannot load wintun.dll ({}); make sure it is installed next to atp.exe",
                io::Error::last_os_error()
            ),
        ));
    }
    unsafe {
        Ok(WintunApi {
            create_adapter: load_symbol(module, "WintunCreateAdapter")?,
            open_adapter: load_symbol(module, "WintunOpenAdapter")?,
            close_adapter: load_symbol(module, "WintunCloseAdapter")?,
            start_session: load_symbol(module, "WintunStartSession")?,
            end_session: load_symbol(module, "WintunEndSession")?,
            get_read_wait_event: load_symbol(module, "WintunGetReadWaitEvent")?,
            receive_packet: load_symbol(module, "WintunReceivePacket")?,
            release_receive_packet: load_symbol(module, "WintunReleaseReceivePacket")?,
            allocate_send_packet: load_symbol(module, "WintunAllocateSendPacket")?,
            send_packet: load_symbol(module, "WintunSendPacket")?,
        })
    }
}

fn wintun_api() -> io::Result<&'static WintunApi> {
    static API: OnceLock<Result<WintunApi, String>> = OnceLock::new();
    match API.get_or_init(|| load_wintun().map_err(|e| e.to_string())) {
        Ok(api) => Ok(api),
        Err(e) => Err(io::Error::other(e.clone())),
    }
}

struct WindowsTun {
    api: &'static WintunApi,
    adapter: *mut c_void,
    session: *mut c_void,
    stop_event: HANDLE,
    stopped: Arc<AtomicBool>,
    reader: StdMutex<Option<JoinHandle<()>>>,
    writer: StdMutex<Option<JoinHandle<()>>>,
}

// Wintun handles are safe to use from multiple threads (one concurrent reader
// and one concurrent writer); access is serialized by our dedicated threads.
unsafe impl Send for WindowsTun {}
unsafe impl Sync for WindowsTun {}

impl Drop for WindowsTun {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        unsafe {
            SetEvent(self.stop_event);
        }
        if let Ok(mut slot) = self.writer.lock() {
            if let Some(handle) = slot.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut slot) = self.reader.lock() {
            if let Some(handle) = slot.take() {
                let _ = handle.join();
            }
        }
        unsafe {
            (self.api.end_session)(self.session);
            (self.api.close_adapter)(self.adapter);
            CloseHandle(self.stop_event);
        }
    }
}

/// Opened Windows Wintun device.
pub struct TunDevice {
    // Channel endpoints are dropped before `inner` so helper threads stop
    // promptly even if the device is never split (e.g. failed handshake).
    rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    tx: Option<std::sync::mpsc::Sender<Vec<u8>>>,
    name: String,
    inner: Arc<WindowsTun>,
}

/// Reader half of the Wintun device.
pub struct TunReader {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    _inner: Arc<WindowsTun>,
}

/// Writer half of the Wintun device.
pub struct TunWriter {
    // Declared first so the sender is dropped before `_inner` during cleanup.
    tx: std::sync::mpsc::Sender<Vec<u8>>,
    _inner: Arc<WindowsTun>,
}

impl TunDevice {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn split(mut self) -> (TunReader, TunWriter) {
        let rx = self.rx.take().expect("TUN reader already split");
        let tx = self.tx.take().expect("TUN writer already split");
        (
            TunReader {
                rx,
                _inner: Arc::clone(&self.inner),
            },
            TunWriter {
                tx,
                _inner: self.inner,
            },
        )
    }
}

impl TunReader {
    pub async fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.rx.recv().await {
            Some(packet) => {
                let n = packet.len().min(buf.len());
                buf[..n].copy_from_slice(&packet[..n]);
                Ok(n)
            }
            None => Ok(0),
        }
    }
}

impl TunWriter {
    pub async fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() {
            return Ok(());
        }
        self.tx
            .send(packet.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Wintun session closed"))
    }
}

/// Open the Windows Wintun adapter and start a packet session.
pub fn open_tun() -> io::Result<TunDevice> {
    let api = wintun_api()?;
    let name_w = wide(ADAPTER_NAME);
    let tunnel_w = wide("Allotrope");
    let (adapter, session) = unsafe {
        let mut adapter =
            (api.create_adapter)(name_w.as_ptr(), tunnel_w.as_ptr(), std::ptr::null());
        if adapter.is_null() {
            // A previous crashed helper may have left the adapter behind.
            adapter = (api.open_adapter)(name_w.as_ptr());
        }
        if adapter.is_null() {
            return Err(io::Error::other(format!(
                "WintunCreateAdapter failed: {}",
                io::Error::last_os_error()
            )));
        }
        let session = (api.start_session)(adapter, SESSION_RING_CAPACITY);
        if session.is_null() {
            let err = io::Error::last_os_error();
            (api.close_adapter)(adapter);
            return Err(io::Error::other(format!(
                "WintunStartSession failed: {err}"
            )));
        }
        (adapter, session)
    };

    let read_event = unsafe { (api.get_read_wait_event)(session) };
    let stop_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if read_event == 0 || stop_event == 0 {
        let err = io::Error::last_os_error();
        unsafe {
            (api.end_session)(session);
            (api.close_adapter)(adapter);
            if stop_event != 0 {
                CloseHandle(stop_event);
            }
        }
        return Err(io::Error::other(format!(
            "cannot create Wintun wait events: {err}"
        )));
    }

    let stopped = Arc::new(AtomicBool::new(false));
    let (packet_tx, packet_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (send_tx, send_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let session_addr = session as usize;

    let reader_stopped = Arc::clone(&stopped);
    let reader = std::thread::Builder::new()
        .name("wintun-rx".into())
        .spawn(move || {
            let session = session_addr as *mut c_void;
            while !reader_stopped.load(Ordering::SeqCst) {
                let mut size: u32 = 0;
                let ptr = unsafe { (api.receive_packet)(session, &mut size) };
                if !ptr.is_null() {
                    let packet = unsafe { std::slice::from_raw_parts(ptr, size as usize) }.to_vec();
                    unsafe { (api.release_receive_packet)(session, ptr) };
                    if !packet.is_empty() && packet_tx.send(packet).is_err() {
                        break;
                    }
                    continue;
                }
                let err = unsafe { GetLastError() };
                if err == ERROR_NO_MORE_ITEMS {
                    let handles: [HANDLE; 2] = [read_event, stop_event];
                    unsafe {
                        WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE);
                    }
                    continue;
                }
                if err == ERROR_HANDLE_EOF {
                    break;
                }
                // Some transient/unknown error: avoid a busy spin.
                std::thread::sleep(Duration::from_millis(20));
            }
        })
        .map_err(io::Error::other)?;

    let writer_stopped = Arc::clone(&stopped);
    let writer = std::thread::Builder::new()
        .name("wintun-tx".into())
        .spawn(move || {
            let session = session_addr as *mut c_void;
            loop {
                if writer_stopped.load(Ordering::SeqCst) {
                    break;
                }
                let packet = match send_rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(packet) => packet,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                };
                let mut attempts = 0u32;
                loop {
                    if writer_stopped.load(Ordering::SeqCst) {
                        break;
                    }
                    let ptr = unsafe { (api.allocate_send_packet)(session, packet.len() as u32) };
                    if !ptr.is_null() {
                        unsafe {
                            std::ptr::copy_nonoverlapping(packet.as_ptr(), ptr, packet.len());
                            (api.send_packet)(session, ptr);
                        }
                        break;
                    }
                    let err = unsafe { GetLastError() };
                    // Ring is full: wait for the receive side to drain it.
                    if err != ERROR_BUFFER_OVERFLOW {
                        break;
                    }
                    attempts = attempts.saturating_add(1);
                    if attempts > 2000 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        })
        .map_err(io::Error::other)?;

    let inner = Arc::new(WindowsTun {
        api,
        adapter,
        session,
        stop_event,
        stopped,
        reader: StdMutex::new(Some(reader)),
        writer: StdMutex::new(Some(writer)),
    });
    Ok(TunDevice {
        name: ADAPTER_NAME.to_string(),
        inner,
        rx: Some(packet_rx),
        tx: Some(send_tx),
    })
}

fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn run_powershell(script: &str) -> io::Result<String> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| io::Error::other(format!("failed to run powershell.exe: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(io::Error::other(format!(
            "Windows network configuration failed: {detail}"
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_netsh(args: &[&str]) -> io::Result<()> {
    let output = Command::new("netsh.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| io::Error::other(format!("failed to run netsh.exe: {e}")))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        return Err(io::Error::other(format!(
            "netsh {} failed: {}",
            args.join(" "),
            if detail.is_empty() {
                String::from_utf8_lossy(&output.stdout).trim().to_string()
            } else {
                detail.to_string()
            }
        )));
    }
    Ok(())
}

/// Configure the Wintun adapter (IPv4 address, MTU, DNS, IPv6 sink route).
pub fn configure_interface(
    name: &str,
    local: Ipv4Addr,
    _peer: Option<Ipv4Addr>,
    netmask: &str,
    mtu: u16,
) -> io::Result<()> {
    let prefix = super::netmask_to_prefix(netmask)?;
    let alias = ps_quote(name);
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $alias = {alias}\n\
         $idx = (Get-NetAdapter -Name $alias).ifIndex\n\
         Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue\n\
         New-NetIPAddress -InterfaceIndex $idx -IPAddress '{local}' -PrefixLength {prefix} -PolicyStore ActiveStore | Out-Null\n\
         Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @('1.1.1.1')\n\
         Set-DnsClient -InterfaceIndex $idx -RegisterThisConnectionsAddress $false\n\
         Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv6 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue\n\
         New-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv6 -IPAddress 'fd00:1::1' -PrefixLength 64 -PolicyStore ActiveStore | Out-Null\n\
         Get-NetRoute -InterfaceIndex $idx -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue\n\
         New-NetRoute -InterfaceIndex $idx -DestinationPrefix '::/0' -NextHop '::' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null\n\
         Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -InterfaceMetric 1\n\
         Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv6 -InterfaceMetric 1\n\
         Clear-DnsClientCache"
    );
    run_powershell(&script)?;
    let mtu_arg = format!("mtu={mtu}");
    run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "subinterface",
        name,
        &mtu_arg,
        "store=active",
    ])?;
    Ok(())
}

/// Add an IPv4 route via the Wintun adapter.
pub fn add_route(name: &str, cidr: &str) -> io::Result<()> {
    let (network, _mask, prefix) = super::parse_cidr(cidr)?;
    let destination = format!("{network}/{prefix}");
    let alias = ps_quote(name);
    let dest = ps_quote(&destination);
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $idx = (Get-NetAdapter -Name {alias}).ifIndex\n\
         Get-NetRoute -InterfaceIndex $idx -DestinationPrefix {dest} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue\n\
         New-NetRoute -InterfaceIndex $idx -DestinationPrefix {dest} -NextHop '0.0.0.0' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null"
    );
    run_powershell(&script)?;
    Ok(())
}

/// Remove a route previously added by [`add_route`] (best effort).
pub fn remove_route(name: &str, cidr: &str) -> io::Result<()> {
    let (network, _mask, prefix) = super::parse_cidr(cidr)?;
    let destination = format!("{network}/{prefix}");
    let alias = ps_quote(name);
    let dest = ps_quote(&destination);
    let script = format!(
        "$ErrorActionPreference = 'SilentlyContinue'\n\
         $adapter = Get-NetAdapter -Name {alias}\n\
         if ($adapter) {{\n\
           $idx = $adapter.ifIndex\n\
           Get-NetRoute -InterfaceIndex $idx -DestinationPrefix {dest} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue\n\
         }}"
    );
    run_powershell(&script)?;
    Ok(())
}

/// Install a /32 bypass route for the VPN server via the physical default
/// gateway so carrier traffic never enters the Wintun tunnel.
pub fn ensure_server_bypass(server_ip: Ipv4Addr) -> io::Result<()> {
    let ip = ps_quote(&server_ip.to_string());
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $ip = {ip}\n\
         $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore | Where-Object {{ $_.InterfaceAlias -ne 'Allotrope' -and $_.InterfaceAlias -notlike 'Allotrope*' }})\n\
         if ($routes.Count -eq 0) {{ throw 'no physical default route found' }}\n\
         $best = $routes | Sort-Object {{ [int]$_.RouteMetric + [int](Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceMetric }} | Select-Object -First 1\n\
         $ifIndex = [int]$best.ifIndex\n\
         $nextHop = [string]$best.NextHop\n\
         $dest = \"$ip/32\"\n\
         Get-NetRoute -DestinationPrefix $dest -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue\n\
         if ($nextHop -and $nextHop -ne '0.0.0.0') {{\n\
           New-NetRoute -DestinationPrefix $dest -InterfaceIndex $ifIndex -NextHop $nextHop -RouteMetric 1 -PolicyStore ActiveStore | Out-Null\n\
         }} else {{\n\
           New-NetRoute -DestinationPrefix $dest -InterfaceIndex $ifIndex -RouteMetric 1 -PolicyStore ActiveStore | Out-Null\n\
         }}\n\
         $check = Find-NetRoute -RemoteIPAddress $ip | Select-Object -First 1\n\
         if ($check -and [int]$check.InterfaceIndex -ne $ifIndex) {{ throw \"bypass route resolved via $($check.InterfaceIndex), expected $ifIndex\" }}"
    );
    run_powershell(&script)?;
    Ok(())
}
