<p align="center">
  <img src="src/app_logo.png" alt="Discord Shield" width="128" />
</p>

<h1 align="center">Discord Shield</h1>

<p align="center">
  Zero-Server DPI Evasion & Local Tunnel for Discord on Windows and Android
</p>

---

Discord Shield is a lightweight, open-source **Windows** and **Android** application engineered to restore low-latency Discord text, media, updater, browser, and voice connectivity across networks with Deep Packet Inspection (DPI), DNS hijacking, TLS SNI filtering, and UDP/WebRTC disruption.

There are **no remote VPN servers, no relays, no accounts, and no telemetry**. Both apps run 100% locally on your device using a shared release version defined in [`VERSION`](VERSION).

---

## Architecture

### Windows (`src/` & `installer/`)
1. **Kernel DPI Engine (`zapret` `winws.exe` v72.12):** Multi-profile WinDivert desynchronization covering Discord web/API/updater (`TCP 80, 443`), voice signaling (`TCP 2053, 2083, 2087, 2096, 8443`), QUIC (`UDP 443`), and Discord Voice IP Discovery / STUN (`UDP 3478–3479, 19294–19344, 50000–65535`).
2. **Local SOCKS5 Desync Relay (`ciadpi.exe` + `SocksRelayService`):** TLS record splitting, SNI fragmentation, disorder, safe fake-SNI (`-Q rand`), and multi-IP failover.
3. **Encrypted DoH DNS Gate (`DnsGateService`):** WinDivert-scoped UDP:53 interception strictly for Discord-managed domains (`discord.com`, `*.discord.media`, CDN, etc.), resolving via encrypted DoH over `ciadpi.exe` (with non-53 UDP/TCP and clean edge pool fallbacks) so `discord_media.exe`, Phoenix, and browsers bypass poisoned ISP DNS automatically.
4. **Coordinated Voice DTLS Layer (`UdpDesyncService`):** Runs in `dtlsOnly` mode alongside `winws.exe` (handling DTLS `16 FE` and IPv6 without duplicating `winws` discovery/STUN fakes), and automatically switches to full Discovery + STUN + DTLS mode on no-driver strategies.
5. **Desktop Bridge & Browser PAC:** Temporary `drover` bridge (`version.dll`, `drover.ini`, `drover-packet.bin`) and scoped local PAC server (`127.0.0.1:1085`), both cleanly removed on disconnect/exit.

### Android (`android/`, Kotlin + Jetpack Compose + NDK)
1. **Zero-Root Local `VpnService` + `hev-socks5-tunnel` v2.21.0:** Captures TCP, UDP, and virtual DNS (`10.255.0.2`) directly on-device (`arm64-v8a`, `armeabi-v7a`, `x86_64`, 16KB page-aligned).
2. **Native ByeDPI Core (`libbyedpi.so`):** Vendored `hufrea/byedpi` v0.17.3 with restart-safe JNI wrapper and native TTL-controlled UDP decoy sender (`jniSendUdpWithTtl`).
3. **Split-Tunnel & Persistent Controls:** Defaults to **Discord & mobile browsers only** (with a one-tap toggle for all apps), persistent VPN foreground notification with **Disconnect** action, and Quick Settings tile.
4. **Encrypted DoH & Voice Desync:** Resolves DNS inside the tunnel via encrypted DoH (`CleanDnsService`), drops blocked QUIC/443 so clients fall back cleanly to TCP TLS, and desyncs Discord IP Discovery, STUN, and DTLS handshakes with hybrid low-TTL + full-TTL bursts.
5. **Visual Parity & In-App Updates:** Matches the Windows UI (animated padlock, purple/dark theme gradients, ping badge, 9-region selector with flags, Privacy Policy modal, GitHub © chip, and GitHub Releases in-app APK updater).

---

## Supported Regions (Auto-Detect + 8 Profiles)

- **Iran (`IR`):** Multi-ISP (Zapret Fake+Split), Shatel / TCI / Asiatech, MCI / Irancell / Rightel, Domestic SNI + Disorder, Aggressive Auto-TTL, and no-driver fallbacks.
- **Turkey (`TR`):** Türk Telekom, Turkcell/Superonline, Vodafone TR, Türksat Kablonet (BTK DNS poisoning + SNI split + anti-cheat-safe mode).
- **Russia (`RU`):** Rostelecom, MTS, Beeline, MegaFon, Dom.ru, Tele2 (TSPU `seqovl`, `multidisorder`, `hostfakesplit`, `autottl`).
- **UAE / Middle East (`AE`):** e& (Etisalat), du, STC, Ooredoo, Omantel.
- **Egypt (`EG`):** Telecom Egypt (WE/TE Data), Vodafone EG, Orange EG, Etisalat EG (Sandvine DPI evasion).
- **Pakistan (`PK`):** PTCL, Nayatel, StormFiber, Jazz, Zong (WMS DPI evasion).
- **Belarus (`BY`):** Beltelecom, A1, MTS BY (OAC gateway evasion).
- **Global (`GL`):** Generic restrictive institutional, campus, and public Wi-Fi networks.

> **Zero-server note:** Because Discord Shield performs strictly local DPI manipulation with no external relay servers, networks that apply unconditional IP blackholes or drop 100% of foreign UDP outright may still prevent direct connections.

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
