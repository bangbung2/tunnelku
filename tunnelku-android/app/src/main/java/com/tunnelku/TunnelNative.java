package com.tunnelku;

/**
 * JNI binding for libetunnel.so (Go engine, built from tunnelku/cmd/etunnel).
 * Method names must match the exported JNI symbols in that library.
 */
public final class TunnelNative {
    private TunnelNative() {
    }

    static {
        System.loadLibrary("etunnel");
    }

    public static native int TunnelStart(String resolver, String domain, String password,
                                         String socksAddr, String qtypesCsv, int pollMs, int inflight, int sockets);

    public static native void TunnelStop();

    public static native int TunnelReady();

    public static native String TunnelLastError();

    /** Set by TunnelService while running; used by the Go engine via JNI callback. */
    public static volatile TunnelService svc;

    /** Called from native code (tk_protect) for every outbound engine socket. */
    public static boolean protectFd(int fd) {
        TunnelService s = svc;
        return s != null && s.protect(fd);
    }
}
