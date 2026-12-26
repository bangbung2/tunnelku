package com.tunnelku;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Main screen: account fields, presets, link import/export, connect, ping, log. */
public final class MainActivity extends Activity {
    private static final int VPN_REQUEST = 1;

    private EditText domainEt;
    private EditText passwordEt;
    private EditText resolverEt;
    private EditText linkEt;
    private Spinner resolverSp;
    private Spinner pollSp;
    private Spinner tuningSp;
    private Spinner splitSp;
    private Spinner qtypeModeSp;
    private Spinner qtypeCatSp;
    private EditText qtypeEt;
    private TextView statusTv;
    private TextView logTv;
    private ScrollView logScroll;
    private Button connectBtn;
    private TunnelService.LogListener logListener;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();
        loadPrefsToUi();
        TunnelService.initLogFile(this);
        TunnelService.installCrashHandler();
        if (TunnelService.logSnapshot().isEmpty()) {
            String tail = TunnelService.readLogTail(300);
            if (!tail.isEmpty()) {
                appendLog("--- riwayat log sebelumnya ---");
                for (String line : tail.split("\n")) {
                    appendLog(line);
                }
            }
        }
        logListener = line -> runOnUiThread(() -> appendLog(line));
        TunnelService.setLogListener(logListener);
    }

    @Override
    protected void onDestroy() {
        TunnelService.setLogListener(null);
        super.onDestroy();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshConnectionUi();
    }

    // ---------- UI construction ----------

    private float dp(float v) {
        return v * getResources().getDisplayMetrics().density;
    }

    private TextView text(String s, float sizeSp, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sizeSp);
        if (bold) {
            t.setTypeface(t.getTypeface(), android.graphics.Typeface.BOLD);
        }
        return t;
    }

    private EditText edit(String hint) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setSingleLine(true);
        e.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return e;
    }

    private Button button(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return b;
    }

    private Spinner spinner(List<String> items) {
        Spinner sp = new Spinner(this);
        ArrayAdapter<String> ad = new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_item, items);
        ad.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        sp.setAdapter(ad);
        sp.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return sp;
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) dp(16);
        root.setPadding(pad, pad, pad, pad);

        TextView title = text("TunnelKu", 24, true);
        root.addView(title);
        statusTv = text("Status: Terputus", 14, true);
        root.addView(statusTv);

        domainEt = edit("Domain tunnel (mis. vpn76322.1bin.ccwu.cc)");
        root.addView(domainEt);
        passwordEt = edit("Password akun");
        passwordEt.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        root.addView(passwordEt);

        root.addView(text("Resolver", 13, true));
        resolverSp = spinner(Arrays.asList(Settings.RESOLVER_LABELS));
        root.addView(resolverSp);
        resolverEt = edit("Resolver custom (opsional, mis. 1.1.1.1:53)");
        root.addView(resolverEt);

        root.addView(text("Mode polling", 13, true));
        List<String> pollLabels = new ArrayList<>();
        for (String[] p : Settings.POLL_MODES) {
            pollLabels.add(p[0]);
        }
        pollSp = spinner(pollLabels);
        root.addView(pollSp);

        root.addView(text("Tuning", 13, true));
        List<String> tuningLabels = new ArrayList<>();
        for (String[] t : Settings.TUNING) {
            tuningLabels.add(t[0]);
        }
        tuningSp = spinner(tuningLabels);
        root.addView(tuningSp);

        root.addView(text("Split tunneling", 13, true));
        splitSp = spinner(Arrays.asList(Settings.SPLIT_LABELS));
        root.addView(splitSp);

        root.addView(text("QTYPE transport", 13, true));
        qtypeModeSp = spinner(Arrays.asList(Settings.QTYPE_PRESET_LABELS));
        root.addView(qtypeModeSp);
        qtypeCatSp = spinner(Arrays.asList(Settings.QTYPE_NAMES));
        root.addView(qtypeCatSp);
        qtypeEt = edit("QTYPE custom csv (mis. 16,10,48) - opsional");
        root.addView(qtypeEt);
        qtypeModeSp.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                qtypeCatSp.setEnabled(pos == Settings.QTYPE_PRESET_LABELS.length - 1);
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
        qtypeCatSp.setEnabled(false);

        linkEt = edit("Tempel link tunnelku://...");
        root.addView(linkEt);
        LinearLayout linkRow = new LinearLayout(this);
        linkRow.setOrientation(LinearLayout.HORIZONTAL);
        Button importBtn = button("Impor Link");
        importBtn.setOnClickListener(v -> importLink(linkEt.getText().toString()));
        linkRow.addView(importBtn);
        Button copyBtn = button("Salin Link");
        copyBtn.setOnClickListener(v -> copyLink());
        linkRow.addView(copyBtn);
        root.addView(linkRow);

        connectBtn = button("Hubungkan");
        connectBtn.setGravity(Gravity.CENTER);
        connectBtn.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        connectBtn.setOnClickListener(v -> onConnectToggle());
        root.addView(connectBtn);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button pingBtn = button("Tes Ping");
        pingBtn.setOnClickListener(v -> pingTest());
        row.addView(pingBtn);
        Button appsBtn = button("Pilih Aplikasi");
        appsBtn.setOnClickListener(v -> {
            savePrefsFromUi();
            startActivity(new Intent(this, AppsActivity.class));
        });
        row.addView(appsBtn);
        root.addView(row);

        logTv = new TextView(this);
        logTv.setTextSize(11);
        logTv.setTypeface(android.graphics.Typeface.MONOSPACE);
        logTv.setTextIsSelectable(true);
        logScroll = new ScrollView(this);
        logScroll.addView(logTv);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        lp.topMargin = (int) dp(8);
        logScroll.setLayoutParams(lp);
        root.addView(logScroll);

        setContentView(root);
    }

    // ---------- prefs <-> UI ----------

    private String effectiveQTypesCsv() {
        String custom = qtypeEt.getText().toString().trim();
        if (!custom.isEmpty()) {
            return custom;
        }
        int m = qtypeModeSp.getSelectedItemPosition();
        if (m == Settings.QTYPE_PRESET_LABELS.length - 1) {
            return String.valueOf(Settings.QTYPE_CODES[qtypeCatSp.getSelectedItemPosition()]);
        }
        return Settings.QTYPE_PRESET_VALUES[m];
    }

    private String effectiveResolver() {
        String custom = resolverEt.getText().toString().trim();
        if (!custom.isEmpty()) {
            return custom.contains(":") ? custom : custom + ":53";
        }
        return Settings.RESOLVER_VALUES[resolverSp.getSelectedItemPosition()];
    }

    private int pollVal() {
        return Integer.parseInt(Settings.POLL_MODES[pollSp.getSelectedItemPosition()][1]);
    }

    private int inflightVal() {
        return Integer.parseInt(Settings.TUNING[tuningSp.getSelectedItemPosition()][1]);
    }

    private int socketsVal() {
        return Integer.parseInt(Settings.TUNING[tuningSp.getSelectedItemPosition()][2]);
    }

    private void loadPrefsToUi() {
        domainEt.setText(Settings.getString(this, "domain", ""));
        passwordEt.setText(Settings.getString(this, "password", ""));
        String resolver = Settings.getString(this, "resolver", "");
        int ri = -1;
        for (int i = 0; i < Settings.RESOLVER_VALUES.length; i++) {
            if (Settings.RESOLVER_VALUES[i].equals(resolver)) {
                ri = i;
                break;
            }
        }
        if (ri >= 0) {
            resolverSp.setSelection(ri);
        } else if (!resolver.isEmpty()) {
            resolverEt.setText(resolver);
        }
        int poll = Settings.getInt(this, "pollMs", 100);
        for (int i = 0; i < Settings.POLL_MODES.length; i++) {
            if (Integer.parseInt(Settings.POLL_MODES[i][1]) == poll) {
                pollSp.setSelection(i);
                break;
            }
        }
        int inflight = Settings.getInt(this, "inflight", 32);
        int sockets = Settings.getInt(this, "sockets", 2);
        for (int i = 0; i < Settings.TUNING.length; i++) {
            if (Integer.parseInt(Settings.TUNING[i][1]) == inflight
                    && Integer.parseInt(Settings.TUNING[i][2]) == sockets) {
                tuningSp.setSelection(i);
                break;
            }
        }
        String split = Settings.getString(this, "splitMode", "all");
        for (int i = 0; i < Settings.SPLIT_MODES.length; i++) {
            if (Settings.SPLIT_MODES[i].equals(split)) {
                splitSp.setSelection(i);
                break;
            }
        }
        int qm = Settings.getInt(this, "qtypeMode", 0);
        if (qm >= 0 && qm < Settings.QTYPE_PRESET_LABELS.length) {
            qtypeModeSp.setSelection(qm);
        }
        int qc = Settings.getInt(this, "qtypeCode", 99);
        for (int i = 0; i < Settings.QTYPE_CODES.length; i++) {
            if (Settings.QTYPE_CODES[i] == qc) {
                qtypeCatSp.setSelection(i);
                break;
            }
        }
        qtypeCatSp.setEnabled(qm == Settings.QTYPE_PRESET_LABELS.length - 1);
        qtypeEt.setText(Settings.getString(this, "qtypesCustom", ""));
    }

    private void savePrefsFromUi() {
        Settings.putString(this, "domain", domainEt.getText().toString().trim());
        Settings.putString(this, "password", passwordEt.getText().toString().trim());
        Settings.putString(this, "resolver", effectiveResolver());
        Settings.putInt(this, "pollMs", pollVal());
        Settings.putInt(this, "inflight", inflightVal());
        Settings.putInt(this, "sockets", socketsVal());
        Settings.putString(this, "splitMode",
                Settings.SPLIT_MODES[splitSp.getSelectedItemPosition()]);
        Settings.putInt(this, "qtypeMode", qtypeModeSp.getSelectedItemPosition());
        Settings.putInt(this, "qtypeCode", Settings.QTYPE_CODES[qtypeCatSp.getSelectedItemPosition()]);
        Settings.putString(this, "qtypesCustom", qtypeEt.getText().toString().trim());
        Settings.putString(this, "qtypes", effectiveQTypesCsv());
    }

    // ---------- connection ----------

    private void refreshConnectionUi() {
        if (TunnelService.isRunning) {
            connectBtn.setText("Putuskan");
            statusTv.setText("Status: Berjalan");
        } else {
            connectBtn.setText("Hubungkan");
            statusTv.setText("Status: Terputus");
        }
    }

    private void onConnectToggle() {
        try {
            onConnectToggleInner();
        } catch (Throwable e) {
            appendLog("Gagal memulai: " + e);
            TunnelService.log("onConnectToggle gagal: " + e);
            Toast.makeText(this, "Gagal: " + e, Toast.LENGTH_LONG).show();
        }
    }

    private void onConnectToggleInner() {
        if (TunnelService.isRunning) {
            stopService(new Intent(this, TunnelService.class));
            appendLog("Memutus tunnel...");
            statusTv.setText("Status: Terputus");
            connectBtn.setText("Hubungkan");
            return;
        }
        savePrefsFromUi();
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, VPN_REQUEST);
        } else {
            startTunnel();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_REQUEST) {
            if (resultCode == RESULT_OK) {
                startTunnel();
            } else {
                appendLog("Izin VPN ditolak");
                Toast.makeText(this, "Izin VPN diperlukan", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void startTunnel() {
        String domain = domainEt.getText().toString().trim();
        String password = passwordEt.getText().toString().trim();
        if (domain.isEmpty() || password.isEmpty()) {
            appendLog("Domain dan password wajib diisi");
            Toast.makeText(this, "Domain/password kosong", Toast.LENGTH_SHORT).show();
            return;
        }
        Intent i = new Intent(this, TunnelService.class);
        if (Build.VERSION.SDK_INT >= 26) {
            startForegroundService(i);
        } else {
            startService(i);
        }
        connectBtn.setText("Putuskan");
        statusTv.setText("Status: Menghubungkan...");
        appendLog("Memulai tunnel ke " + domain + " via " + effectiveResolver());
        new Thread(() -> {
            for (int k = 0; k < 60 && TunnelService.isRunning; k++) {
                int ready = 0;
                try {
                    ready = TunnelNative.TunnelReady();
                } catch (Throwable ignored) {
                }
                if (ready != 0) {
                    runOnUiThread(() -> statusTv.setText("Status: Terhubung (handshake OK)"));
                    return;
                }
                sleepQuiet(500);
            }
        }).start();
    }

    // ---------- ping test ----------

    private void pingTest() {
        savePrefsFromUi();
        appendLog("Tes koneksi: mengambil http://example.com lewat tunnel...");
        final String resolver = effectiveResolver();
        final String domain = domainEt.getText().toString().trim();
        final String password = passwordEt.getText().toString().trim();
        final String qtypes = effectiveQTypesCsv();
        final int poll = pollVal();
        final int inflight = inflightVal();
        final int sockets = socketsVal();
        new Thread(() -> {
            boolean startedHere = false;
            try {
                boolean readyNow = TunnelNative.TunnelReady() != 0;
                if (!readyNow && !TunnelService.isRunning) {
                    int r = TunnelNative.TunnelStart(resolver, domain, password, "127.0.0.1:18080", qtypes, poll, inflight, sockets);
                    if (r != 0) {
                        appendLog("Tes ping: engine gagal start (" + r + ")");
                        return;
                    }
                    startedHere = true;
                    long dl = System.currentTimeMillis() + 20000;
                    while (TunnelNative.TunnelReady() == 0 && System.currentTimeMillis() < dl) {
                        Thread.sleep(200);
                    }
                    if (TunnelNative.TunnelReady() == 0) {
                        appendLog("Tes ping: handshake timeout (cek domain/resolver/password)");
                        return;
                    }
                }
                long t0 = System.nanoTime();
                String body = httpViaSocks("example.com", 80, "/");
                long ms = (System.nanoTime() - t0) / 1000000;
                appendLog("Tes ping OK " + ms + "ms, " + body.length() + " byte"
                        + (body.contains("Example") ? ", konten terverifikasi" : ""));
            } catch (Throwable e) {
                appendLog("Tes ping gagal: " + e);
            } finally {
                if (startedHere) {
                    TunnelNative.TunnelStop();
                }
            }
        }).start();
    }

    private static String httpViaSocks(String host, int port, String path) throws Exception {
        Socket s = new Socket();
        s.connect(new InetSocketAddress("127.0.0.1", 18080), 10000);
        s.setSoTimeout(30000);
        OutputStream out = s.getOutputStream();
        InputStream in = s.getInputStream();
        out.write(new byte[]{5, 1, 0});
        out.flush();
        byte[] greet = readN(in, 2);
        if (greet[0] != 5 || greet[1] != 0) {
            throw new IOException("SOCKS greeting gagal");
        }
        byte[] h = host.getBytes(StandardCharsets.UTF_8);
        byte[] req = new byte[5 + h.length + 2];
        req[0] = 5;
        req[1] = 1;
        req[2] = 0;
        req[3] = 3;
        req[4] = (byte) h.length;
        System.arraycopy(h, 0, req, 5, h.length);
        req[5 + h.length] = (byte) (port >> 8);
        req[6 + h.length] = (byte) port;
        out.write(req);
        out.flush();
        byte[] rep = readN(in, 4);
        if (rep[1] != 0) {
            throw new IOException("SOCKS connect gagal rep=" + rep[1]);
        }
        int atyp = rep[3] & 0xff;
        int skip = atyp == 1 ? 4 : atyp == 4 ? 16 : (in.read() & 0xff);
        readN(in, skip + 2);
        String http = "GET " + path + " HTTP/1.0\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
        out.write(http.getBytes(StandardCharsets.UTF_8));
        out.flush();
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
        }
        s.close();
        return bos.toString(StandardCharsets.UTF_8.name());
    }

    private static byte[] readN(InputStream in, int count) throws Exception {
        byte[] b = new byte[count];
        int off = 0;
        while (off < count) {
            int r = in.read(b, off, count - off);
            if (r < 0) {
                throw new EOFException();
            }
            off += r;
        }
        return b;
    }

    // ---------- link import/export ----------

    private void importLink(String link) {
        try {
            String s = link.trim();
            int schemeEnd = s.indexOf("://");
            if (schemeEnd < 0) {
                throw new Exception("format link salah");
            }
            String rest = s.substring(schemeEnd + 3);
            int hash = rest.indexOf('#');
            if (hash >= 0) {
                rest = rest.substring(0, hash);
            }
            String query = "";
            int q = rest.indexOf('?');
            if (q >= 0) {
                query = rest.substring(q + 1);
                rest = rest.substring(0, q);
            }
            int at = rest.lastIndexOf('@');
            if (at < 0) {
                throw new Exception("link tanpa '@'");
            }
            String userinfo = rest.substring(0, at);
            String hostPart = rest.substring(at + 1);
            byte[] raw = android.util.Base64.decode(userinfo,
                    android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP);
            String plain = new String(raw, StandardCharsets.UTF_8);
            int pc = plain.indexOf(':');
            String pw = pc >= 0 ? plain.substring(pc + 1) : plain;
            Map<String, String> params = parseQuery(query);
            String tunnel = params.get("tunnel");
            if (tunnel == null || tunnel.isEmpty()) {
                tunnel = hostPart;
            }
            domainEt.setText(tunnel);
            passwordEt.setText(pw);
            String res = params.get("resolver");
            if (res != null && !res.isEmpty()) {
                resolverEt.setText(res);
            }
            String qts = params.get("qtypes");
            if (qts != null && !qts.isEmpty()) {
                qtypeEt.setText(qts);
            }
            savePrefsFromUi();
            appendLog("Link berhasil diimpor: domain=" + tunnel);
            Toast.makeText(this, "Link diimpor", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            appendLog("Gagal impor link: " + e.getMessage());
            Toast.makeText(this, "Format link tidak valid", Toast.LENGTH_SHORT).show();
        }
    }

    private void copyLink() {
        try {
            String plain = "plain:" + passwordEt.getText().toString().trim();
            String b64 = android.util.Base64.encodeToString(
                    plain.getBytes(StandardCharsets.UTF_8),
                    android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING);
            String domain = domainEt.getText().toString().trim();
            String link = "tunnelku://" + b64 + "@tunnelku?tunnel="
                    + URLEncoder.encode(domain, StandardCharsets.UTF_8.name())
                    + "&resolver="
                    + URLEncoder.encode(effectiveResolver(), StandardCharsets.UTF_8.name())
                    + "&qtypes="
                    + URLEncoder.encode(effectiveQTypesCsv(), StandardCharsets.UTF_8.name())
                    + "#TunnelKu";
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("tunnelku-link", link));
            appendLog("Link disalin ke clipboard");
            Toast.makeText(this, "Link disalin", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            appendLog("Gagal membuat link: " + e);
        }
    }

    private static Map<String, String> parseQuery(String query) throws Exception {
        Map<String, String> m = new HashMap<>();
        if (query == null || query.isEmpty()) {
            return m;
        }
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                m.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8.name()),
                        URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8.name()));
            }
        }
        return m;
    }

    // ---------- misc ----------

    private void appendLog(final String line) {
        // Safe from any thread: tunnel/ping background threads also log here.
        runOnUiThread(() -> {
            logTv.append(line + "\n");
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    private static void sleepQuiet(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
