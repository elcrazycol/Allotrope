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

    /**
     * Probes protocols/servers and returns the chosen endpoint JSON:
     * {ok, name, servers, server, carrier, rtt_ms, auto_carrier, address, peer, mtu, fec, server_input}.
     * Call from a background thread: may probe TLS and Media with timeouts.
     */
    static native String chooseCarrier(String key, String carrier, String server);

    /**
     * Starts an L3 session on the VpnService tun fd. `carrier` is the explicit
     * carrier selected for the TUN address; `autoProtocol` remembers that the
     * user chose protocol Auto (enables TLS <-> Media switching).
     */
    static native String startSession(int fd, String key, String carrier, String server, boolean autoProtocol);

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

    /** Stable device label shown in the central panel's device list. */
    static native void setDeviceName(String name);

    /**
     * Fetches a live subscription URL. Returns JSON:
     * {ok, key, user, enabled, quota_bytes, used_bytes, expires_at, max_devices,
     *  active_leases, sub_status, issued_at, servers:[{name,host,online,used_bytes,active_leases}]}
     * or {ok:false, error}. Call from a background thread.
     */
    static native String fetchSubscription(String url);
}
