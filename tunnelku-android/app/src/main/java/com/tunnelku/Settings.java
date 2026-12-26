package com.tunnelku;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** SharedPreferences wrapper + preset tables for the TunnelKu app. */
public final class Settings {
    private Settings() {
    }

    public static final String[] RESOLVER_VALUES = {
            "1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "8.8.4.4:53",
            "9.9.9.9:53", "208.67.222.222:53"
    };
    public static final String[] RESOLVER_LABELS = {
            "Cloudflare 1.1.1.1", "Cloudflare 1.0.0.1", "Google 8.8.8.8",
            "Google 8.8.4.4", "Quad9 9.9.9.9", "OpenDNS 208.67.222.222"
    };

    /** label, pollMs */
    public static final String[][] POLL_MODES = {
            {"Hemat baterai (500ms)", "500"},
            {"Normal (100ms)", "100"},
            {"Cepat (50ms)", "50"},
            {"Ultra (20ms)", "20"},
    };

    /** label, inflight, sockets */
    public static final String[][] TUNING = {
            {"Ringan", "16", "1"},
            {"Seimbang", "32", "2"},
            {"Kencang", "64", "4"},
            {"Ekstrem", "128", "4"},
    };

    public static final String[] SPLIT_MODES = {"all", "allowed", "blocked"};
    public static final String[] SPLIT_LABELS = {
            "Semua aplikasi", "Hanya aplikasi terpilih", "Kecualikan aplikasi terpilih"
    };

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences("tunnelku", Context.MODE_PRIVATE);
    }

    public static String getString(Context c, String k, String def) {
        return prefs(c).getString(k, def);
    }

    public static void putString(Context c, String k, String v) {
        prefs(c).edit().putString(k, v).apply();
    }

    public static int getInt(Context c, String k, int def) {
        return prefs(c).getInt(k, def);
    }

    public static void putInt(Context c, String k, int v) {
        prefs(c).edit().putInt(k, v).apply();
    }

    public static Set<String> getSet(Context c, String k) {
        return new HashSet<>(prefs(c).getStringSet(k, Collections.emptySet()));
    }

    public static void putSet(Context c, String k, Set<String> v) {
        prefs(c).edit().putStringSet(k, new HashSet<>(v)).apply();
    }

    public static final String[] QTYPE_PRESET_LABELS = {
            "SPF+DHCID (cepat)", "NULL", "UNSPEC (103)", "A saja (lambat)", "AAAA saja",
            "CNAME saja", "DNSKEY saja", "Rotasi TXT-NULL-DNSKEY-AAAA-A",
            "Rotasi Mega", "Satu tipe dari katalog..."
    };
    public static final String[] QTYPE_PRESET_VALUES = {
            "99,49", "10", "103", "1", "28", "5", "48", "16,10,48,28,1",
            "16,10,103,48,5,28,1,99,33,15,12,2,257,52,44,43", ""
    };

    public static final String[] QTYPE_NAMES = {
            "A", "SOA", "NS", "CNAME", "MR", "WKS", "MX", "MINFO", "RP", "NSAP",
            "KEY", "SIG", "TXT", "PX", "GPOS", "AAAA", "NXT", "EID", "ATMA", "LOC",
            "SRV", "MF", "NIMLOC", "MD", "RT", "PTR", "IPSECKEY", "DS", "NAPTR", "NULL",
            "RRSIG", "CERT", "MB", "DHCID", "X25", "DNSKEY", "NINFO", "NSEC3", "KX",
            "NSEC3PARAM", "AFSDB", "SMIMEA", "CDS", "CDNSKEY", "TALINK", "HIP", "SVCB",
            "ISDN", "SINK", "OPENPGPKEY", "NSEC", "HINFO", "APL", "A6", "HHIT", "DNAME",
            "TLSA", "BRID", "ZONEMD", "MG", "CSYNC", "NSAP-PTR", "HTTPS", "L64", "GID",
            "TSIG", "EUI64", "NID", "MAILB", "UNECE", "RKEY", "SPF", "L32", "DSYNC",
            "TKEY", "URI", "WALLET", "EUI48", "ANY", "SSHFP", "CAA", "UNSPEC", "MAILA",
            "AMTRELAY", "CLA", "TA", "ISO", "RESINFO", "UINFO", "AVC", "DOA",
            "IPN", "UID", "LP", "DLV", "AXFR", "IXFR"
    };
    public static final int[] QTYPE_CODES = {
            1, 6, 2, 5, 9, 11, 15, 14, 17, 22,
            25, 24, 16, 26, 27, 28, 30, 31, 34, 29,
            33, 4, 32, 3, 21, 12, 45, 43, 35, 10,
            46, 37, 7, 49, 19, 48, 56, 50, 36,
            51, 18, 53, 59, 60, 58, 55, 64,
            20, 40, 61, 47, 13, 42, 38, 65281, 39,
            52, 65284, 63, 8, 62, 23, 65, 106, 102,
            250, 109, 104, 253, 65282, 57, 99, 105, 66,
            249, 256, 65283, 108, 255, 44, 257, 103, 254,
            260, 65285, 32768, 65286, 261, 100, 258, 123,
            65287, 101, 107, 32769, 252, 251
    };
}
