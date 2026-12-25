<p align="center">
  <img src="src/app_logo.png" alt="Discord Shield" width="128" />
</p>

<h1 align="center">Discord Shield</h1>

<p align="center">
  Local DPI Evasion &amp; Optional Custom Proxy / V2Ray Tunnel for Discord on Windows and Android
</p>

---

Discord Shield is a lightweight, open-source **Windows** and **Android** application engineered to restore low-latency Discord text, media, updater, browser, and voice connectivity across home broadband and cellular/tethered networks with Deep Packet Inspection (DPI), DNS hijacking, TLS SNI filtering, and UDP/WebRTC disruption.

Built-in bypass mode runs **100% locally on your device** with no remote VPN servers, no accounts, and no telemetry. An optional **Custom Proxy / V2Ray** section in the menu lets you import your own `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://` URI, or Xray JSON. Both apps share a single release version defined in [`VERSION`](VERSION).

---

## Architecture

### Windows (`src/` & `installer/`)
1. **Kernel DPI Engine (`winws.exe` v72.12):** Multi-profile WinDivert desynchronization covering Discord web/API/updater (`TCP 80, 443`), voice signaling (`TCP 2053, 2083, 2087, 2096, 8443`), QUIC (`UDP 443`), and Discord Voice IP Discovery / STUN (`UDP 3478–3479, 19294–19344, 50000–65535`).
2. **Local SOCKS5 Desync Relay (`ciadpi.exe` + `SocksRelayService`):** Dual-stack TLS record splitting, SNI fragmentation, disorder, safe fake-SNI (`-Q rand`), micro-split / OOB / low-TTL cellular profiles, and multi-IP failover.
3. **Encrypted DoH DNS Gate (`DnsGateService`):** WinDivert-scoped UDP:53 interception strictly for Discord-managed domains (`discord.com`, `*.discord.media`, CDN, etc.), resolving via concurrent racing DoH (IPv4 + IPv6 IP literals) with non-53 UDP/TCP and exact subdomain edge pool fallbacks so `discord_media.exe`, Phoenix, and browsers bypass poisoned ISP DNS automatically.
4. **Coordinated Voice DTLS Layer (`UdpDesyncService`):** Runs in `dtlsOnly` mode alongside `winws.exe` (handling DTLS `16 FE` and IPv6 without duplicating discovery/STUN fakes), and switches to full Discovery + STUN + DTLS mode on no-driver strategies.
5. **Custom Proxy / V2Ray (`Xray-core` v26.3.27):** Optional modal in the `⋮` menu with URI parser, file attachment import (`.json` Xray/Sing-box/SIP008, `.yaml`/`.yml` Clash/Mihomo, `.txt`/`.sub`/`.conf` URIs, multi-layer Base64, URL-encoded links, or gzip), drag-and-drop & Windows "Open with" forwarding, multi-profile switcher, live Gateway test, and automatic temp config cleanup.
6. **Desktop Bridge & Browser PAC:** Temporary `drover` bridge (`version.dll`, `drover.ini`, `drover-packet.bin`) and scoped local PAC server (`127.0.0.1:1085`), both cleanly removed on disconnect/exit.

### Android (`android/`, Kotlin + Jetpack Compose + NDK)
- **Supported Versions:** Android **8.0 Oreo (API 26) – Android 15 (API 35)** (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
1. **Zero-Root Local `VpnService` + `hev-socks5-tunnel` v2.21.0:** Captures TCP, UDP, and mapped DNS (`198.18.0.2:53` → `198.18.128.0/17`, `MTU 1400`) directly on-device with 16KB page-aligned native libraries.
2. **Native ByeDPI Core (`libbyedpi.so`):** Vendored `hufrea/byedpi` v0.17.3 with restart-safe JNI wrapper and native TTL-controlled UDP decoy sender (`jniSendUdpWithTtl`).
3. **Smart Split-Tunneling & Browser Compatibility:** Defaults to **Discord & mobile browsers only** (with a one-tap toggle for all apps). Discord domains, multi-segment Post-Quantum TLS SNI, and known Discord edge IPs route through the bypass core; normal websites connect directly with clean DNS and intact QUIC/HTTP3.
4. **Custom Proxy / V2Ray (`libxray.so` v26.3.27):** Optional modal in the `⋮` menu supporting `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://`, Xray/Sing-box/SIP008 JSON, Clash YAML, multi-layer Base64 subscriptions, URL-encoded links, gzip, manual file import, Android **Share to** / **Open with**, multi-profile switching, and live Test button.
5. **Visual Parity & In-App Updates:** Minimalist geometric adaptive launcher icon, animated padlock UI, persistent VPN foreground notification with **Disconnect** action, Quick Settings tile, diagnostics copy (including network type, `proxied`/`direct` counts, and TUN packet stats), and GitHub Releases in-app APK updater.

---

## Supported Regions (Auto-Detect + 8 Profiles)

Every region includes both **home broadband** and **cellular/tethering-safe** profiles, automatically prioritized when mobile data or USB/Wi-Fi tethering is detected:

- **Iran (`IR`):** Cellular micro-split/OOB/TS disorder, Multi-ISP (Fake + Split), Shatel / TCI / Asiatech, MCI / Irancell / Rightel, Domestic SNI + Disorder, and no-driver fallbacks.
- **Turkey (`TR`):** Türk Telekom, Turkcell/Superonline, Vodafone TR, Türksat Kablonet (BTK DNS poisoning + SNI split + cellular & anti-cheat-safe modes).
- **Russia (`RU`):** Rostelecom, MTS, Beeline, MegaFon, Dom.ru, Tele2 (TSPU `seqovl`, `multidisorder`, `hostfakesplit`, `autottl`, and cellular profiles).
- **UAE / Middle East (`AE`):** e& (Etisalat), du, STC, Ooredoo, Omantel.
- **Egypt (`EG`):** Telecom Egypt (WE/TE Data), Vodafone EG, Orange EG, Etisalat EG (Sandvine DPI evasion).
- **Pakistan (`PK`):** PTCL, Nayatel, StormFiber, Jazz, Zong (WMS DPI evasion).
- **Belarus (`BY`):** Beltelecom, A1, MTS BY (OAC gateway evasion).
- **Global (`GL`):** Generic restrictive institutional, campus, mobile, and public Wi-Fi networks.

> **Zero-server note:** Built-in DPI bypass performs strictly local packet manipulation with no external relay servers; networks that apply unconditional IP blackholes or drop 100% of foreign UDP outright may require using your own Custom Proxy / V2Ray URI.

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
