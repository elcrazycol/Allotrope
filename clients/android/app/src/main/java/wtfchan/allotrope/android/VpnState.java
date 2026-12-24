package wtfchan.allotrope.android;

/** In-process state shared between AtpVpnService and MainActivity. */
final class VpnState {
    static volatile String state = "disconnected"; // disconnected | connecting | connected | error
    static volatile String server = "";
    static volatile double rttMs = -1;
    static volatile double handshakeMs = -1;
    static volatile boolean pingPending = false;
    static volatile String message = "";

    private VpnState() {}

    static void set(String state, double rttMs, double handshakeMs, String message) {
        VpnState.state = state;
        VpnState.server = "";
        VpnState.rttMs = rttMs;
        VpnState.handshakeMs = handshakeMs;
        VpnState.pingPending = false;
        VpnState.message = message == null ? "" : message;
    }

    static boolean isActive() {
        String s = state;
        return "connected".equals(s) || "connecting".equals(s);
    }
}
