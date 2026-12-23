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
    pub uptime_secs: u64,
    pub message: String,
}

struct Inner {
    state: State,
    carrier: String,
    handshake_ms: Option<f64>,
    rtt_ms: Option<f64>,
    connected_at: Option<Instant>,
    message: String,
}

pub struct ClientStatus {
    inner: Mutex<Inner>,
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
                connected_at: None,
                message: String::new(),
            }),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    pub fn set_connecting(&self, carrier: &str) {
        self.with(|s| {
            s.state = State::Connecting;
            s.carrier = carrier.to_string();
            s.handshake_ms = None;
            s.rtt_ms = None;
            s.connected_at = None;
            s.message.clear();
        });
    }

    pub fn set_connected(&self, carrier: &str, handshake_ms: f64) {
        self.with(|s| {
            s.state = State::Connected;
            s.carrier = carrier.to_string();
            s.handshake_ms = Some(handshake_ms);
            s.rtt_ms = None;
            s.connected_at = Some(Instant::now());
            s.message.clear();
        });
    }

    pub fn set_rtt(&self, rtt_ms: f64) {
        self.with(|s| s.rtt_ms = Some(rtt_ms));
    }

    /// Note that a resumed carrier was attached after a transient outage.
    pub fn set_reconnected(&self, carrier: &str) {
        self.with(|s| {
            s.state = State::Connected;
            s.carrier = carrier.to_string();
            if s.connected_at.is_none() {
                s.connected_at = Some(Instant::now());
            }
            s.message.clear();
        });
    }

    pub fn set_reconnecting(&self, message: &str) {
        self.with(|s| {
            s.state = State::Connecting;
            s.rtt_ms = None;
            s.message = message.to_string();
        });
    }

    pub fn set_error(&self, message: impl Into<String>) {
        self.with(|s| {
            s.state = State::Error;
            s.rtt_ms = None;
            s.connected_at = None;
            s.message = message.into();
        });
    }

    pub fn set_disconnected(&self) {
        self.with(|s| {
            s.state = State::Disconnected;
            s.rtt_ms = None;
            s.connected_at = None;
            s.message.clear();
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
            uptime_secs: s.connected_at.map(|t| t.elapsed().as_secs()).unwrap_or(0),
            message: s.message.clone(),
        })
    }
}
