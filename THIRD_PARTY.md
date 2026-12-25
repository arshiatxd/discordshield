# Third-Party Components

Discord Shield's own application code (`src/`, `installer/`, and `android/app/src/main/java/`) is open source under the [MIT License](LICENSE).

For convenience, this repository bundles the following upstream binaries, native libraries, source files, and decoy payloads. All sizes and SHA-256 hashes below were computed directly from the files committed in this repository.

## Windows (`src/Core/`)

| File | Component | Version | Upstream Source | License | Size (bytes) | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| `winws.exe` | zapret (`winws` Win64) | `v72.12` | https://github.com/bol-van/zapret-win-bundle | MIT | `223232` | `2DA71E80878DC270AC83F5893ECBB841F9752A57F1DA8FF9325636B4346BC632` |
| `cygwin1.dll` | Cygwin runtime for `winws.exe` | bundled w/ zapret | https://github.com/bol-van/zapret-win-bundle | LGPL-3.0+ | `2954293` | `103104A52E5293CE418944725DF19E2BF81AD9269B9A120D71D39028E821499B` |
| `ciadpi.exe` | ByeDPI (`ciadpi`) | `0.17.3` | https://github.com/hufrea/byedpi | MIT | `129024` | `EB53CEEEB981CC6735AC24BB1E51E725280B86630E80FDF19DDC4EE4A5B54EF4` |
| `xray.exe` | Xray-core (Win64, optional Custom Proxy / V2Ray) | `v26.12.22` | https://github.com/XTLS/Xray-core | MPL-2.0 | `36195328` | `AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB` |
| `WinDivert.dll` | WinDivert | `2.2` | https://github.com/basil00/WinDivert | LGPL-3.0 / GPL-2.0 | `47616` | `16ABD6A029E65557C6A309BEA7B13BF81FFF4E193567582E1CDDBF6719F323E0` |
| `WinDivert64.sys` | WinDivert 64-bit driver | `2.2` | https://reqrypt.org/windivert.html | LGPL-3.0 / GPL-2.0 | `94144` | `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2` |
| `version.dll` | discord-drover | — | https://github.com/hdrover/discord-drover | See upstream repository | `2351104` | `4EC839F1ECB25E7BEFB3A52D6CE521B0EC946DA860002EFEB527DEF045BD31C8` |
| `drover-packet.bin` | QUIC/UDP decoy payload | — | https://github.com/hdrover/discord-drover | See upstream repository | `1200` | `2FE18B3BD20807D36704D0B072092EE49AE84EDCA907A4420AB9A0F0F28FDDCF` |
| `tls_clienthello_www_google_com.bin` | TLS ClientHello decoy | `v72.13` | https://github.com/bol-van/zapret | MIT | `681` | `936C2BEE4CFB80AA3C426B2DCBCC834B3FBCD1ADB17172959DC569C73A14275C` |
| `quic_initial_www_google_com.bin` | QUIC Initial decoy | `v72.13` | https://github.com/bol-van/zapret | MIT | `1200` | `F4589C57749F956BB30538197A521D7005F8B0A8723B4707E72405E51DDAC50A` |
| `stun.bin` | STUN Binding decoy | `v72.13` | https://github.com/bol-van/zapret | MIT | `100` | `9CD5469309780CA56C0BD97266524A48C7EE529D02C3179CFECB20B260A59641` |
| `dtls_clienthello_w3_org.bin` | DTLS ClientHello decoy | `v72.13` | https://github.com/bol-van/zapret | MIT | `226` | `5BACD8CB6BD451F2374E55BC066B632E3C88FB852E3A44F19E6246C04D127BE5` |

## Android (`android/`)

| Path | Component | Version | Upstream Source | License | Size (bytes) | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| `android/app/src/main/cpp/byedpi/*` | ByeDPI C source (built via NDK into `libbyedpi.so`) | `0.17.3` | https://github.com/hufrea/byedpi | MIT | source | upstream tag `v0.17.3` |
| `android/app/src/main/jniLibs/arm64-v8a/libhev-socks5-tunnel.so` | hev-socks5-tunnel | `2.21.0` | https://github.com/heiher/hev-socks5-tunnel | MIT | `359920` | `1131F5B80DC3E85E90F8868077B70ABFE1B9B7DE6A10D3DC5C21392C48B6A703` |
| `android/app/src/main/jniLibs/armeabi-v7a/libhev-socks5-tunnel.so` | hev-socks5-tunnel | `2.21.0` | https://github.com/heiher/hev-socks5-tunnel | MIT | `245680` | `5EA69FDC1961A6E3915AB15BC75C176CEA3391D599417334762C3665A58F7B28` |
| `android/app/src/main/jniLibs/x86_64/libhev-socks5-tunnel.so` | hev-socks5-tunnel | `2.21.0` | https://github.com/heiher/hev-socks5-tunnel | MIT | `361136` | `E1B2850A5E76BAD81CE4260E98E5510AF2198161E308269EEEF1FA9142D2148D` |
| `android/app/src/main/jniLibs/arm64-v8a/libxray.so` | Xray-core (Android arm64-v8a) | `v26.12.22` | https://github.com/XTLS/Xray-core | MPL-2.0 | `34791768` | `D52E809BB9371A3A98902352C46F39F8D13FD13A1610BF583633DA4CC044A523` |
| `android/app/src/main/jniLibs/armeabi-v7a/libxray.so` | Xray-core (Linux arm32-v7a static) | `v26.12.22` | https://github.com/XTLS/Xray-core | MPL-2.0 | `35717244` | `097D2BEC557A9254E54FB326A1A7214644DFAA1D4BDA0D8136FD1CA0C8DA2E6A` |
| `android/app/src/main/jniLibs/x86_64/libxray.so` | Xray-core (Android amd64) | `v26.12.22` | https://github.com/XTLS/Xray-core | MPL-2.0 | `37520664` | `34C7AEC256BA06C36B93E8FE7E251ACF2DA7DE95FFDEB7F04BB2683BAD1E6A88` |
| `android/app/src/main/assets/drover-packet.bin` | QUIC/UDP decoy payload | — | https://github.com/hdrover/discord-drover | See upstream repository | `1200` | `2FE18B3BD20807D36704D0B072092EE49AE84EDCA907A4420AB9A0F0F28FDDCF` |
| `android/app/src/main/assets/stun.bin` | STUN Binding decoy | `v72.13` | https://github.com/bol-van/zapret | MIT | `100` | `9CD5469309780CA56C0BD97266524A48C7EE529D02C3179CFECB20B260A59641` |
| `android/app/src/main/assets/dtls_clienthello_w3_org.bin` | DTLS ClientHello decoy | `v72.13` | https://github.com/bol-van/zapret | MIT | `226` | `5BACD8CB6BD451F2374E55BC066B632E3C88FB852E3A44F19E6246C04D127BE5` |

## Plain-Text Configuration Maintained in This Repository

- `VERSION` — Single source of truth for Windows and Android app versions
- `src/Core/discord-list.txt` — Discord hostname list used by `winws.exe`
- `src/Core/drover.ini` — Local proxy configuration pointing `drover` to `http://127.0.0.1:1080`
