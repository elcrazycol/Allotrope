package wtfchan.allotrope.android;

/** JNI bridge into the Rust ATP/1 L3 core (libatp_android.so). */
final class AtpNative {
    static {
        System.loadLibrary("atp_android");
    }

    private AtpNative() {}

    /** Returns JSON: {ok, name, carrier, address, peer, mtu, fec, server} or {ok:false, error}. */
    static native String describe(String key, String carrier);

    /** Starts an L3 session on the VpnService tun fd. Returns JSON {ok} or {ok:false, error}. */
    static native String startSession(int fd, String key, String carrier);

    /** Returns JSON status: {state, carrier, handshake_ms, rtt_ms, uptime_secs, message}. */
    static native String statusJson();

    /** Cancels the active session (tun fd is closed by the service). */
    static native void stopSession();
}
