//! Shared connection status for GUI/helper/JNI consumers.
//!
//! The core L3 runner updates a [`ClientStatus`] while it connects, pumps
//! packets and measures RTT. Front-ends serialize snapshots to JSON for their
//! UI (menu-bar app, Android activity).

use std::sync::Mutex;
use std::time::Instant;

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Disconnected,
    Connecting,
    Connected,
    Error,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Disconnected => "disconnected",
            State::Connecting => "connecting",
            State::Connected => "connected",
            State::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusSnapshot {
    pub state: String,
    pub carrier: String,
    pub handshake_ms: Option<f64>,
    pub rtt_ms: Option<f64>,
    /// Display name of the server currently used by the session.
    pub server: String,
    /// True while a requested on-demand RTT measurement is in flight.
    pub ping_pending: bool,
    pub uptime_secs: u64,
    pub message: String,
    /// Set when the native client asks the front-end to restart the tunnel
    /// with another carrier (TLS <-> Media). Absent in normal status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub switch_to: Option<String>,
}

struct Inner {
    state: State,
    carrier: String,
    handshake_ms: Option<f64>,
    rtt_ms: Option<f64>,
    server: String,
    ping_pending: bool,
    connected_at: Option<Instant>,
    message: String,
    switch_to: Option<String>,
}

pub struct ClientStatus {
    inner: Mutex<Inner>,
    ping_notify: tokio::sync::Notify,
    reconnect_notify: tokio::sync::Notify,
}

impl Default for ClientStatus {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientStatus {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                state: State::Disconnected,
                carrier: String::new(),
                handshake_ms: None,
                rtt_ms: None,
                server: String::new(),
                ping_pending: false,
                connected_at: None,
                message: String::new(),
                switch_to: None,
            }),
            ping_notify: tokio::sync::Notify::new(),
            reconnect_notify: tokio::sync::Notify::new(),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    pub fn set_connecting(&self, carrier: &str) {
        self.set_connecting_on(carrier, "");
    }

    /// Start connecting to a specific selected server.
    pub fn set_connecting_on(&self, carrier: &str, server: &str) {
        self.with(|s| {
            s.state = State::Connecting;
            s.carrier = carrier.to_string();
            s.server = server.to_string();
            s.handshake_ms = None;
            s.rtt_ms = None;
            s.ping_pending = false;
            s.connected_at = None;
            s.message.clear();
            s.switch_to = None;
        });
    }

    /// Update the current server display name (e.g. after Auto selection).
    pub fn set_server(&self, server: &str) {
        self.with(|s| s.server = server.to_string());
    }

    pub fn set_message(&self, message: &str) {
        self.with(|s| s.message = message.to_string());
    }

    pub fn set_connected(&self, carrier: &str, handshake_ms: f64) {
        self.with(|s| {
            s.state = State::Connected;
            s.carrier = carrier.to_string();
            s.handshake_ms = Some(handshake_ms);
            s.rtt_ms = None;
            s.ping_pending = false;
            s.connected_at = Some(Instant::now());
            s.message.clear();
            s.switch_to = None;
        });
    }

    pub fn set_rtt(&self, rtt_ms: f64) {
        self.with(|s| {
            s.rtt_ms = Some(rtt_ms);
            s.ping_pending = false;
        });
    }

    /// Finish an on-demand ping that did not receive a PONG.
    pub fn set_ping_failed(&self) {
        self.with(|s| {
            s.rtt_ms = None;
            s.ping_pending = false;
        });
    }

    pub fn clear_ping_pending(&self) {
        self.with(|s| s.ping_pending = false);
    }

    /// Ask the L3 runner to perform one encrypted PING/PONG measurement.
    pub fn request_ping(&self) {
        self.with(|s| s.ping_pending = true);
        self.ping_notify.notify_one();
    }

    /// Resolves when a front-end requests an on-demand ping.
    pub async fn wait_ping_request(&self) {
        self.ping_notify.notified().await;
    }

    /// Ask the L3 runner to drop the current carrier and reconnect immediately
    /// (e.g. Android reported an underlying network handover).
    pub fn request_reconnect(&self) {
        let connected = self.with(|s| s.state == State::Connected);
        if connected {
            self.reconnect_notify.notify_one();
        }
    }

    /// Resolves when a front-end requests an immediate carrier reconnect.
    pub async fn wait_reconnect_request(&self) {
        self.reconnect_notify.notified().await;
    }

    /// Note that a resumed carrier was attached after a transient outage.
    pub fn set_reconnected(&self, carrier: &str) {
        self.with(|s| {
            s.state = State::Connected;
            s.carrier = carrier.to_string();
            s.ping_pending = false;
            if s.connected_at.is_none() {
                s.connected_at = Some(Instant::now());
            }
            s.message.clear();
            s.switch_to = None;
        });
    }

    pub fn set_reconnecting(&self, message: &str) {
        self.with(|s| {
            s.state = State::Connecting;
            s.rtt_ms = None;
            s.ping_pending = false;
            s.message = message.to_string();
            s.switch_to = None;
        });
    }

    /// Ask the front-end to restart the VPN session on another carrier
    /// (e.g. TLS -> Media) after the current carrier became unusable.
    pub fn set_switch_carrier(&self, carrier: &str) {
        self.with(|s| {
            s.state = State::Connecting;
            s.rtt_ms = None;
            s.ping_pending = false;
            s.message = "reconnecting".to_string();
            s.switch_to = Some(carrier.to_string());
        });
    }

    pub fn switch_carrier(&self) -> Option<String> {
        self.with(|s| s.switch_to.clone())
    }

    pub fn clear_switch_carrier(&self) {
        self.with(|s| s.switch_to = None);
    }

    pub fn set_error(&self, message: impl Into<String>) {
        self.with(|s| {
            s.state = State::Error;
            s.rtt_ms = None;
            s.server.clear();
            s.ping_pending = false;
            s.connected_at = None;
            s.message = message.into();
            s.switch_to = None;
        });
    }

    pub fn set_disconnected(&self) {
        self.with(|s| {
            s.state = State::Disconnected;
            s.rtt_ms = None;
            s.server.clear();
            s.ping_pending = false;
            s.connected_at = None;
            s.message.clear();
            s.switch_to = None;
        });
    }

    pub fn state(&self) -> State {
        self.with(|s| s.state)
    }

    pub fn snapshot(&self) -> StatusSnapshot {
        self.with(|s| StatusSnapshot {
            state: s.state.as_str().to_string(),
            carrier: s.carrier.clone(),
            handshake_ms: s.handshake_ms,
            rtt_ms: s.rtt_ms,
            server: s.server.clone(),
            ping_pending: s.ping_pending,
            uptime_secs: s.connected_at.map(|t| t.elapsed().as_secs()).unwrap_or(0),
            message: s.message.clone(),
            switch_to: s.switch_to.clone(),
        })
    }
}
