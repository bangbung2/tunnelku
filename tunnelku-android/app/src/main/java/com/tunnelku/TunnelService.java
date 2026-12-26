package com.tunnelku;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.File;
import java.io.FileWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import hev.htproxy.TProxyService;

/**
 * VpnService: starts the Go engine (SOCKS5 on 127.0.0.1:18080), establishes
 * the TUN interface and hands its fd to hev-socks5-tunnel, which forwards
 * IP packets into that SOCKS5 port. Engine sockets are protected from the
 * VPN through TunnelNative.protectFd.
 */
public final class TunnelService extends VpnService {
    private static final String TAG = "TunnelKuService";
    private static final String SOCKS_ADDR = "127.0.0.1:18080";
    private static final String TUN_ADDR = "10.0.0.2";
    private static final String TUN_ADDR6 = "fc00::1";
    private static final int MTU = 1350;

    public interface LogListener {
        void onLog(String line);
    }

    private static final List<String> LOG_LINES = new ArrayList<>();
    private static LogListener listener;
    public static volatile boolean isRunning;
    private static volatile Context appCtx;
    private static volatile File logFile;

    public static void setLogListener(LogListener l) {
        listener = l;
        if (l != null) {
            synchronized (LOG_LINES) {
                for (String s : LOG_LINES) {
                    l.onLog(s);
                }
            }
        }
    }

    public static List<String> logSnapshot() {
        synchronized (LOG_LINES) {
            return new ArrayList<>(LOG_LINES);
        }
    }

    public static void log(String msg) {
        Log.i(TAG, msg);
        synchronized (LOG_LINES) {
            LOG_LINES.add(msg);
            while (LOG_LINES.size() > 300) {
                LOG_LINES.remove(0);
            }
        }
        LogListener l = listener;
        if (l != null) {
            l.onLog(msg);
        }
        appendToLogFile(msg);
    }

    public static void initLogFile(Context c) {
        appCtx = c.getApplicationContext();
        if (logFile == null) {
            logFile = new File(appCtx.getCacheDir(), "tunnelku.log");
            try {
                if (logFile.length() > 256 * 1024) {
                    byte[] all = java.nio.file.Files.readAllBytes(logFile.toPath());
                    int keep = 128 * 1024;
                    byte[] tail = new byte[keep];
                    System.arraycopy(all, all.length - keep, tail, 0, keep);
                    java.nio.file.Files.write(logFile.toPath(), tail);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void appendToLogFile(String msg) {
        try {
            if (logFile == null && appCtx != null) {
                logFile = new File(appCtx.getCacheDir(), "tunnelku.log");
            }
            if (logFile == null) {
                return;
            }
            FileWriter w = new FileWriter(logFile, true);
            w.write(msg + "\n");
            w.close();
        } catch (Throwable ignored) {
        }
    }

    public static String readLogTail(int maxLines) {
        try {
            if (logFile == null && appCtx != null) {
                logFile = new File(appCtx.getCacheDir(), "tunnelku.log");
            }
            if (logFile == null || !logFile.exists()) {
                return "";
            }
            java.util.List<String> lines = java.nio.file.Files.readAllLines(logFile.toPath());
            int from = Math.max(0, lines.size() - maxLines);
            return String.join("\n", lines.subList(from, lines.size()));
        } catch (Throwable e) {
            return "";
        }
    }

    public static String logFilePath() {
        return logFile == null ? "" : logFile.getAbsolutePath();
    }

    public static void installCrashHandler() {
        final Thread.UncaughtExceptionHandler prev = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((t, e) -> {
            log("CRASH thread=" + t.getName() + " err=" + e);
            if (prev != null) {
                prev.uncaughtException(t, e);
            }
        });
    }

    private volatile boolean running;
    private ParcelFileDescriptor pfd;
    private String hevConfigPath;
    private String resolver;
    private String domain;
    private String password;
    private int pollMs;
    private int inflight;
    private int sockets;
    private String qtypes;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (running) {
            return START_STICKY;
        }
        initLogFile(this);
        installCrashHandler();
        running = true;
        isRunning = true;
        try {
            startForegroundNotification();
        } catch (Throwable e) {
            log("startForeground gagal: " + e);
        }
        Thread t = new Thread(this::run, "tunnelku-service");
        t.start();
        return START_STICKY;
    }

    private void startForegroundNotification() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26 && nm != null) {
            nm.createNotificationChannel(new NotificationChannel(
                    "tunnel", "TunnelKu", NotificationManager.IMPORTANCE_LOW));
        }
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(this, "tunnel")
                .setContentTitle("TunnelKu terhubung")
                .setContentText("VPN DNS tunnel aktif")
                .setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 34) {
            try {
                startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } catch (Throwable e) {
                startForeground(1, n);
            }
        } else {
            startForeground(1, n);
        }
    }

    private void run() {
        try {
            runInner();
        } catch (Throwable e) {
            log("FATAL: " + e);
            cleanup();
            stopSelf();
        }
    }

    private void runInner() {
        domain = Settings.getString(this, "domain", "");
        password = Settings.getString(this, "password", "");
        resolver = Settings.getString(this, "resolver", "1.1.1.1:53");
        pollMs = Settings.getInt(this, "pollMs", 100);
        inflight = Settings.getInt(this, "inflight", 32);
        sockets = Settings.getInt(this, "sockets", 2);
        qtypes = Settings.getString(this, "qtypes", "99,49");
        if ("16".equals(qtypes) && Settings.getInt(this, "qtypeMode", 0) == 0
                && Settings.getString(this, "qtypesCustom", "").isEmpty()) {
            qtypes = "99,49"; // migrate old TXT default to SPF+DHCID
        }
        log("Menyiapkan tunnel domain=" + domain + " resolver=" + resolver);
        log("Memuat native engine + attach protektor...");
        TunnelNative.svc = this;
        if (startEngine() != 0) {
            log("Gagal memulai engine");
            cleanup();
            stopSelf();
            return;
        }
        long deadline = System.currentTimeMillis() + 30000;
        while (running && TunnelNative.TunnelReady() == 0 && System.currentTimeMillis() < deadline) {
            sleep(200);
        }
        log(TunnelNative.TunnelReady() != 0 ? "Handshake OK" : "Handshake belum selesai, engine terus mencoba");
        try {
            log("Membangun TUN...");
            pfd = buildTun();
            if (pfd == null) {
                log("Gagal membuat TUN (izin VPN belum diberikan?)");
                cleanup();
                stopSelf();
                return;
            }
            writeHevConfig();
            log("TUN established fd=" + pfd.getFd() + " config=" + hevConfigPath);
            boolean ok = TProxyService.TProxyStartService(hevConfigPath, pfd.getFd());
            log("hev start: " + ok);
            if (!ok) {
                cleanup();
                stopSelf();
                return;
            }
        } catch (Throwable e) {
            log("Error saat TUN/hev: " + e);
            cleanup();
            stopSelf();
            return;
        }
        log("VPN aktif");
        while (running) {
            sleep(3000);
            if (!running) {
                break;
            }
            if (TunnelNative.TunnelReady() == 0) {
                log("Engine terputus, restart...");
                startEngine();
            }
            boolean hevOk = false;
            try {
                hevOk = TProxyService.TProxyIsRunning();
            } catch (Throwable ignored) {
            }
            if (!hevOk && pfd != null && hevConfigPath != null) {
                log("hev berhenti (detail di cache/hev.log). Service dihentikan bersih.");
                cleanup();
                stopSelf();
                break;
            }
        }
        log("Service berhenti");
    }

    private int startEngine() {
        try {
            TunnelNative.TunnelStop();
        } catch (Throwable ignored) {
        }
        int r = TunnelNative.TunnelStart(resolver, domain, password, SOCKS_ADDR, qtypes, pollMs, inflight, sockets);
        if (r != 0) {
            String errStr = "";
            try {
                errStr = TunnelNative.TunnelLastError();
            } catch (Throwable ignored) {
            }
            log("Engine start: " + r + " err=" + errStr);
        } else {
            log("Engine start: ok");
        }
        return r;
    }

    private ParcelFileDescriptor buildTun() throws Exception {
        Builder b = new Builder();
        b.setSession("TunnelKu");
        b.setMtu(MTU);
        b.addAddress(TUN_ADDR, 32);
        b.addRoute("0.0.0.0", 0);
        String mode = Settings.getString(this, "splitMode", "all");
        if ("allowed".equals(mode)) {
            Set<String> apps = Settings.getSet(this, "allowedApps");
            for (String p : apps) {
                try {
                    b.addAllowedApplication(p);
                } catch (PackageManager.NameNotFoundException ignored) {
                }
            }
        } else {
            if ("blocked".equals(mode)) {
                Set<String> apps = Settings.getSet(this, "blockedApps");
                for (String p : apps) {
                    try {
                        b.addDisallowedApplication(p);
                    } catch (PackageManager.NameNotFoundException ignored) {
                    }
                }
            }
            // Keep this app's own UI/metadata traffic out of the tunnel;
            // engine sockets are additionally protected individually.
            try {
                b.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {
            }
        }
        b.setMetered(false);
        return b.establish();
    }

    private void writeHevConfig() throws Exception {
        String yaml = "tunnel:\n"
                + "  mtu: " + MTU + "\n"
                + "  ipv4: " + TUN_ADDR + "\n"
                + "socks5:\n"
                + "  port: 18080\n"
                + "  address: 127.0.0.1\n"
                + "  udp: 'udp'\n"
                + "misc:\n"
                + "  log-file: '" + new File(getCacheDir(), "hev.log").getAbsolutePath() + "'\n"
                + "  log-level: info\n";
        File f = new File(getCacheDir(), "hev.yml");
        FileWriter w = new FileWriter(f);
        w.write(yaml);
        w.close();
        hevConfigPath = f.getAbsolutePath();
    }

    private void cleanup() {
        try {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService();
            }
        } catch (Throwable ignored) {
        }
        try {
            TunnelNative.TunnelStop();
        } catch (Throwable ignored) {
        }
        if (pfd != null) {
            try {
                pfd.close();
            } catch (Exception ignored) {
            }
            pfd = null;
        }
    }

    @Override
    public void onDestroy() {
        running = false;
        isRunning = false;
        cleanup();
        TunnelNative.svc = null;
        super.onDestroy();
    }

    @Override
    public void onRevoke() {
        running = false;
        isRunning = false;
        cleanup();
        stopSelf();
        super.onRevoke();
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
