package wtfchan.allotrope.android;

/** JNI bridge into the Rust ATP/1 L3 core (libatp_android.so). */
final class AtpNative {
    static {
        System.loadLibrary("atp_android");
    }

    private AtpNative() {}

    /**
     * Returns JSON: {ok, name, servers:[{name,host}], server, carrier, address,
     * peer, mtu, fec, server_input} or {ok:false, error}.
     * `server` is a server display name or "auto" / "".
     */
    static native String describe(String key, String carrier, String server);

    /** Starts an L3 session on the VpnService tun fd. Returns JSON {ok} or {ok:false, error}. */
    static native String startSession(int fd, String key, String carrier, String server);

    /** Returns JSON status: {state, carrier, server, handshake_ms, rtt_ms, ping_pending, uptime_secs, message}. */
    static native String statusJson();

    /** Requests one encrypted PING/PONG RTT measurement to the current server. */
    static native void requestPing();

    /** Starts concurrent encrypted PING/PONG probes to every server in the subscription. */
    static native String startPingAll(String key, String carrier);

    /** Returns JSON {pending, results:[{name,host,done,rtt_ms,error}]}. */
    static native String pingsJson();

    /** Asks the active session to drop its carrier and reconnect right now. */
    static native void requestReconnect();

    /** Cancels the active session (tun fd is closed by the service). */
    static native void stopSession();
}
