<p align="center">
  <img src="src/app_logo.png" alt="Discord Shield" width="128" />
</p>

<h1 align="center">Discord Shield</h1>

<p align="center">
  Local DPI Evasion &amp; Optional Custom Proxy / V2Ray Tunnel for Discord on Windows and Android
</p>

---

Discord Shield is a lightweight, open-source **Windows** and **Android** application engineered to restore low-latency Discord text, media, updater, browser, and voice connectivity across Fiber, ADSL/VDSL, TD-LTE, mobile 4G/5G, and USB/Wi-Fi tethering networks with Deep Packet Inspection (DPI), DNS hijacking, TLS SNI filtering, and UDP/WebRTC disruption.

Built-in bypass mode runs **100% locally on your device** with no remote VPN servers, no accounts, and no telemetry. An optional **Custom Proxy / V2Ray** section in the menu lets you import your own `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://` URI, or Xray JSON. Both apps share a single release version defined in [`VERSION`](VERSION).

---

## Architecture

### Windows (`src/` & `installer/`)
1. **Pure-TCP Kernel DPI Engine (`winws.exe` v72.12):** Multi-profile WinDivert desynchronization focused cleanly on Discord web/API/updater (`TCP 80, 443`) and voice signaling (`TCP 2053, 2083, 2087, 2096, 8443`), using `wssize`, `badseq` SNI spoofing, `datanoack`, `hostfakesplit`, `fakedsplit`, `fakeddisorder`, and low-TTL profiles with zero UDP overlap.
2. **Self-Sorting Local SOCKS5 Relay & Time-Delayed TLS Fragmenter (`ciadpi.exe` + `TimedTlsFragmenter`):** Dual-stack TLS record splitting, SNI fragmentation, disorder, safe fake-SNI (`-Q rand`), per-IP self-sorting auto-mode (`-L 3 -u 3600`), micro-split/OOB cellular profiles, **native paced TLS SNI & micro-fragmentation** (`TCP_NODELAY` + 4–10 ms inter-record delay), and fast multi-IP failover across Cloudflare edge pools.
3. **Encrypted DoH DNS Gate (`DnsGateService`):** WinDivert-scoped UDP:53 interception strictly for Discord-managed domains (`discord.com`, `*.discord.media`, CDN, etc.), resolving via concurrent racing DoH (IPv4 + IPv6 IP literals) with non-53 UDP/TCP and expanded edge pool fallbacks, plus immediate post-gate DNS cache flushing.
4. **Full-Mode Voice Masking & Discord QUIC Suppression (`UdpDesyncService`):** Runs in full mode on Discovery, STUN, DTLS (`16 FE`), and IPv6 using fresh per-session region-aware QUIC Initial and RFC 5389 STUN Binding decoys across TTL=4, TTL=6, and normal TTL; selectively drops Discord-only `UDP:443` QUIC Initials so Discord immediately shifts onto desynced TCP/HTTP2 while leaving other sites untouched.
5. **Dual-Path Verification, Route Memory & Stall Recovery:** Verifies both the local relay and a direct clean-IP kernel TLS handshake before marking Connected, remembers the fastest working profile per network (16 networks, 7-day TTL), and automatically recovers from mid-session stalls.
6. **Custom Proxy / V2Ray (`Xray-core` v26.3.27):** Optional modal in the `⋮` menu with URI parser, file attachment import (`.json` Xray/Sing-box/SIP008, `.yaml`/`.yml` Clash/Mihomo, `.txt`/`.sub`/`.conf` URIs, multi-layer Base64, URL-encoded links, or gzip), drag-and-drop & Windows "Open with" forwarding, multi-profile switcher, live Gateway test, and automatic temp config cleanup.
7. **Desktop Bridge & Browser PAC:** Temporary `drover` bridge (`version.dll`, `drover.ini`, `drover-packet.bin`) and scoped local PAC server (`127.0.0.1:1085`), both cleanly removed on disconnect/exit.

### Android (`android/`, Kotlin + Jetpack Compose + NDK)
- **Supported Versions:** Android **8.0 Oreo (API 26) – Android 15 (API 35)** (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
1. **Zero-Root Local `VpnService` + `hev-socks5-tunnel` v2.21.0:** Captures TCP, UDP, and mapped DNS (`198.18.0.2:53` → `198.18.128.0/17`, `MTU 1400`) directly on-device with 16KB page-aligned native libraries.
2. **Native DPI Core + Time-Delayed TLS Fragmenter:** Self-sorting local SOCKS5 DPI core (`-L 3 -u 3600`) paired with native paced TLS SNI & micro-fragmentation, fast multi-IP Cloudflare edge failover, and multi-TTL (`TTL=4`, `TTL=6`, normal) UDP decoy bursts (`jniSendUdpWithTtl`).
3. **Smart Split-Tunneling, Route Memory & Network-Switch Recovery:** Routes Discord domains, multi-segment TLS SNI, and known Discord edge IPs through the bypass core while normal websites stay direct. Automatically tracks Wi-Fi/cellular switches and stalls, hot-swapping strategies without dropping the VPN tunnel.
4. **Custom Proxy / V2Ray (`libxray.so` v26.3.27):** Optional modal in the `⋮` menu supporting `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://`, Xray/Sing-box/SIP008 JSON, Clash YAML, multi-layer Base64 subscriptions, URL-encoded links, gzip, manual file import, Android **Share to** / **Open with**, multi-profile switching, and live Test button.
5. **Visual Parity & In-App Updates:** Minimalist geometric adaptive launcher icon, animated padlock UI, persistent VPN foreground notification with **Disconnect** action, Quick Settings tile, comprehensive privacy-safe diagnostics, and GitHub Releases in-app APK updater.

---

## Geo-Aware Auto-Detect, Supported ISPs & Estimated Connection Chances

On connect, **Auto-Detect** prioritizes the matching country profile (putting broadband profiles first on Ethernet/Wi-Fi and cellular/tethering profiles first on mobile data/USB tethering), verifies live against the Discord Gateway and Updater CDN, and saves the winning strategy per network.

> **Important Note on Estimates:** Connection chances below are approximate real-world estimates for **built-in server-free DPI bypass** (no VPN / no config). They vary significantly by city, province, router firmware, time of day, and active ISP filtering waves. When an ISP enforces hard IP blackholing or drops 100% of foreign UDP, voice or direct text may require importing a **Custom Proxy / V2Ray** config (`~95–99%`).

### Iran (`IR`)
- **Profile Architecture:** Pure-TCP `wssize` + `badseq` SNI spoofing, `datanoack` + `fakeddisorder`, `hostfakesplit`, `fakedsplit`, low-TTL `split2`, domestic SNI rotation (`digikala.com`, `aparat.com`, `divar.ir`, `snapp.ir`, `torob.com`, `arvancloud.ir`), self-sorting SOCKS5 relay (`-L 3 -u 3600`), paced TLS SNI/micro-fragmentation, multi-TTL voice masking (`TTL=4/6`), and Discord QUIC suppression.

| ISP / Operator | Connection Type | Text / App / Web (Built-in) | Voice / RTC (Built-in) | Notes |
| --- | --- | :---: | :---: | --- |
| **Shatel** | ADSL / VDSL / Fiber | ~55–75% | ~35–55% | Aggressive SNI RSTs & periodic UDP throttling; `wssize` + timed fragment recommended |
| **TCI / Mokhaberat** | ADSL / VDSL / FTTH | ~40–65% | ~25–45% | Heavy stateful TCP reassembly; varies strongly by province |
| **Asiatech** | ADSL / VDSL / Fiber / TD-LTE | ~45–65% | ~30–50% | Periodic Cloudflare CDN throttling; edge IP rotation helps |
| **Sabanet** | ADSL / VDSL / Fiber | ~35–60% | ~20–40% | Strict middlebox reassembly; timed micro-fragment & `datanoack`/`hostfakesplit` targeted |
| **Pars Online** | ADSL / VDSL / Fiber | ~50–70% | ~35–55% | Responds well to low-TTL split & `badseq` profiles |
| **HiWeb** | ADSL / VDSL / Fiber | ~50–70% | ~30–50% | TTL=4 `split2` + domestic SNI prioritized |
| **Pishgaman / Fanava / Respina** | ADSL / VDSL / Fiber | ~45–65% | ~30–50% | Timed micro-fragment & `hostfakesplit` fallbacks included |
| **Zitel** | TD-LTE | ~55–75% | ~40–60% | Generally cleaner peering than fixed ADSL; timed SNI split works well |
| **MobinNet** | TD-LTE | ~45–65% | ~25–45% | Stateful CGNAT; micro-fragment + multi-TTL voice masking |
| **Irancell / MTN** | 4G / 5G / TD-LTE / USB Tether | ~50–70% | ~30–50% | Mobile CGNAT; timed micro-fragment & no-fake `seqovl` avoid fake-packet drops |
| **Hamrah-e Aval / MCI** | 4G / 5G / USB Tether | ~30–55% | ~15–35% | Strictest mobile firewall; heavy `ServerHello`/UDP drops during peak disruptions |
| **Rightel** | 4G / 5G / USB Tether | ~35–55% | ~20–40% | Silent ClientHello drops on some bands; cellular micro-fragment fallback |
| **Shatel Mobile** | 4G / LTE / USB Tether | ~45–65% | ~25–45% | Shares mobile CGNAT characteristics with timed SNI/micro fallbacks |

### Turkey (`TR`)
- **Profile Architecture:** Pure-TCP low-TTL (`TTL=5`) `fake,split2`, auto-TTL `badseq`, auto-TTL `md5sig`, adaptive disorder, BTK hijack IP blocking, post-DNS-gate cache flush, and anti-cheat-safe relay-only fallback.

| ISP / Operator | Connection Type | Text / App / Web (Built-in) | Voice / RTC (Built-in) |
| --- | --- | :---: | :---: |
| **Türk Telekom** | Fiber / VDSL / ADSL / Mobile | ~85–95% | ~80–90% |
| **Turkcell / Superonline** | Fiber / LTE | ~85–95% | ~80–90% |
| **Vodafone Turkey** | Fiber / VDSL / Mobile | ~80–92% | ~75–88% |
| **Türksat Kablonet** | Cable / Fiber | ~85–95% | ~80–90% |

### Russia (`RU`)
- **Profile Architecture:** TSPU `seqovl`, `multidisorder`, `hostfakesplit`, auto-TTL, TS disorder, and cellular micro-split fallbacks.

| ISP / Operator | Connection Type | Text / App / Web (Built-in) | Voice / RTC (Built-in) |
| --- | --- | :---: | :---: |
| **Rostelecom** | Fiber / VDSL | ~80–92% | ~75–88% |
| **MTS** | Fiber / Mobile | ~75–90% | ~70–85% |
| **Beeline** | Fiber / Mobile | ~75–90% | ~70–85% |
| **MegaFon** | Mobile / Fiber | ~70–85% | ~65–80% |
| **ER-Telecom (Dom.ru)** | Fiber | ~80–92% | ~75–88% |
| **Tele2** | Mobile | ~70–85% | ~65–80% |

### UAE / Middle East (`AE`)
- **Profile Architecture:** VoIP/WebRTC desynchronization, low-TTL fake-SNI, and cellular micro-split.

| ISP / Operator | Connection Type | Text / App / Web (Built-in) | Voice / RTC (Built-in) |
| --- | --- | :---: | :---: |
| **e& (Etisalat)** | Fiber / 5G | ~70–85% | ~55–75% |
| **du** | Fiber / 5G | ~70–85% | ~55–75% |
| **STC / Ooredoo / Omantel** | Fiber / Mobile | ~75–88% | ~60–80% |

### Egypt (`EG`)
- **Profile Architecture:** Sandvine `seqovl`, `badseq`/`md5sig`, auto-TTL disorder, and cellular TS disorder.

| ISP / Operator | Connection Type | Text / App / Web (Built-in) | Voice / RTC (Built-in) |
| --- | --- | :---: | :---: |
| **Telecom Egypt (WE)** | VDSL / Fiber | ~80–90% | ~70–85% |
| **Vodafone EG / Orange EG / Etisalat EG** | 4G / Fiber | ~75–88% | ~65–82% |

### Pakistan (`PK`)
- **Profile Architecture:** WMS auto-TTL disorder, `seqovl` split, badsum fake, and DoH DNS gate.

| ISP / Operator | Connection Type | Text / App / Web (Built-in) | Voice / RTC (Built-in) |
| --- | --- | :---: | :---: |
| **PTCL / Nayatel / StormFiber** | Fiber / DSL | ~80–92% | ~75–88% |
| **Jazz / Zong** | 4G / Mobile | ~75–88% | ~65–80% |

### Belarus (`BY`)
- **Profile Architecture:** OAC gateway multi-disorder, auto-TTL `seqovl`, and cellular TS disorder.

| ISP / Operator | Connection Type | Text / App / Web (Built-in) | Voice / RTC (Built-in) |
| --- | --- | :---: | :---: |
| **Beltelecom** | Fiber / DSL | ~80–92% | ~75–88% |
| **A1 / MTS BY** | 4G / Fiber | ~75–88% | ~65–82% |

### Global (`GL`)
- **Supported Networks:** Restrictive institutional, university, campus, hotel, public Wi-Fi, and mobile networks worldwide (**~85–95%** text, **~75–90%** voice).

---

## Building Locally

### Windows
Requires **.NET 10 SDK** and **Inno Setup 6**:
```cmd
build.bat
```
Outputs `releases\Discord Shield Setup.exe` (and copies to your Desktop). Requires **.NET 10 Desktop Runtime (x64)** and Administrator privileges to run.

### Android
Requires **JDK 21**, **Android SDK (API 35)**, and **NDK `28.2.13676358`**:
```powershell
cd android
$env:JAVA_HOME = "C:\Program Files\Microsoft\jdk-21.0.12.8-hotspot"
.\gradlew.bat testDebugUnitTest assembleRelease
```
Release signing reads `android/keystore.properties` (gitignored) or CI environment variables (`ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`).

---

## License

Copyright (c) 2026 Discord Shield Contributors. Released under the [MIT License](LICENSE). See [THIRD_PARTY.md](THIRD_PARTY.md) for bundled upstream components, licenses, and SHA-256 checksums.
