# TunnelKu

![TunnelKu logo](logo.png)

Clean-room DNS tunnel: an Android VPN app + a Go authoritative server that
carry TCP/UDP traffic inside DNS queries to a tunnel domain you control.
No Xray/VLESS/etc. — the transport is plain DNS, with a **pluggable QTYPE**
layer: pick TXT, NULL, CNAME, A, DNSKEY, SVCB, HTTPS, CAA, or almost any
other record type (~110 catalogued), or let the client rotate through a
list with automatic fallback.

```
Android app                                  Your VPS
┌─────────────────────────────┐   DNS      ┌──────────────────────────┐
│ VpnService (TUN)            │            │ tunnelku-server          │
│   -> hev-socks5-tunnel      │  queries   │  authoritative for       │
│   -> SOCKS5 127.0.0.1:18080 │ ─────────► │  your tunnel subdomain   │
│   -> Go engine (libetunnel) │  answers   │  -> dials targets,       │
└─────────────────────────────┘ ◄───────── │     returns framed data  │
        ▲ via public resolver              └──────────────────────────┘
        │   (1.1.1.1, 8.8.8.8, ...)
```

## Features

- TCP CONNECT + UDP ASSOCIATE through a reliable stream layer
  (chunking, cumulative ACK, retransmit, out-of-order delivery)
- Multi-QTYPE transport codecs: raw / raw-length / domain-name /
  character-string / address-chunk patterns, with RFC 3597 raw fallback
  for exotic types; handshake negotiates a downstream chunk cap that
  fits the chosen QTYPE records
- Android app: account fields + preset resolvers, poll-mode presets,
  tuning presets, QTYPE presets + full catalog + custom CSV,
  split tunneling per-app, ping test, live log, auto-reconnect,
  settings persistence, import/export `tunnelku://` links
- Desktop CLI engine for testing (`cmd/engine`)

## Account link format

```
tunnelku://<base64url("plain:"+password)>@<label>?tunnel=<domain>&resolver=<ip:port>&qtypes=<csv>#<name>
```

Example: `tunnelku://cGxhaW46c2VjcmV0@x?tunnel=ns-tk.example.com&resolver=1.1.1.1:53&qtypes=16,10#Mine`

## Server deployment

1. Build the static binary: `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tunnelku-server ./cmd/server`
2. Delegate a subdomain to the host (parent zone):
   - `A  tk1.example.com. 203.0.113.10` (your VPS IP, DNS-only)
   - `NS ns-tk1.example.com. tk1.example.com.`
3. Run it (UDP+TCP 53):

```ini
# /etc/systemd/system/tunnelku-server.service
[Unit]
Description=TunnelKu DNS tunnel server
After=network.target

[Service]
ExecStart=/usr/local/bin/tunnelku-server -addr 0.0.0.0:53 -domain ns-tk1.example.com -password YOUR_PASSWORD
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

The server answers NS/SOA at the apex (`-ns-host` overrides the derived
host name) so public resolvers can verify the delegation.

## Build the Android app

Requirements: Go 1.24+, JDK 21 (full JDK, not JRE), Android SDK 34,
NDK 27, Gradle 8.7.

```bash
# 1) TUN->SOCKS library (open-source hev-socks5-tunnel)
git clone --recurse-submodules https://github.com/heiher/hev-socks5-tunnel
cd hev-socks5-tunnel
$NDK/ndk-build -j2 NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=Android.mk \
  APP_ABI="arm64-v8a x86_64" APP_PLATFORM=android-26

# 2) Go engine shared library (libetunnel.so)
cd tunnelku
CGO_ENABLED=1 GOOS=android GOARCH=arm64 \
  CC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang \
  go build -buildmode=c-shared -o libetunnel.so ./cmd/etunnel
# (repeat with x86_64-linux-android26-clang / GOARCH=amd64)

# 3) APK — copy both .so files into app/src/main/jniLibs/<abi>/, then:
cd tunnelku-android
gradle assembleDebug
```

Prebuilt `.so` files are included under `tunnelku-android/app/src/main/jniLibs/`
so step 1–2 can be skipped for a plain APK build.

## Desktop quick test

```bash
./bin/server -addr 127.0.0.1:53535 -domain t.local -password test123 &
./bin/engine -resolver 127.0.0.1:53535 -domain t.local -password test123 \
             -socks 127.0.0.1:18080 -qtypes 16,10,5,1 &
curl --socks5-hostname 127.0.0.1:18080 http://example.com/
```

## Layout

- `tunnelku/internal/wire` — packet/frame encoding, DNS name codec
- `tunnelku/internal/session` — reliable stream (chunks/ACK/retransmit)
- `tunnelku/internal/dnsmsg` — minimal DNS wire codec
- `tunnelku/internal/qtype` — QTYPE codec registry + catalog
- `tunnelku/internal/engine` — SOCKS5 -> tunnel client engine
- `tunnelku/cmd/server` — authoritative tunnel server
- `tunnelku/cmd/etunnel` — Android JNI wrapper (`libetunnel.so`)
- `tunnelku-android` — Android app (Java, framework UI, VpnService)

## Credits

- TUN handling uses the open-source
  [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel)
  project (GPLv3); its prebuilt library is bundled in the APK.
- Everything else in this repository is an original clean-room
  implementation, MIT licensed (see `LICENSE`).

For educational and lawful use only.
