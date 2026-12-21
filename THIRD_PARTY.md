# Third-Party Components

Discord Shield's own application code (`src/` and `installer/`) is open source under the [MIT License](LICENSE).

For convenience, `src/Core/` bundles the following prebuilt upstream binaries and data files. All hashes below were computed directly from the files committed in this repository.

| File | Component | Version | Upstream Source | License | Size (bytes) | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| `DiscordShieldEngine.exe` | GoodbyeDPI (renamed executable) | `0.2.3rc3` | https://github.com/ValdikSS/GoodbyeDPI | Apache-2.0 | `101888` | `8D412B094BB9C137FF25BA9A794D1122ECC84BB776DEBFF6C249723A13CC31CD` |
| `ciadpi.exe` | ByeDPI (`ciadpi`) | `17.3` | https://github.com/hufrea/byedpi | MIT | `129024` | `EB53CEEEB981CC6735AC24BB1E51E725280B86630E80FDF19DDC4EE4A5B54EF4` |
| `WinDivert.dll` | WinDivert | `2.2` | https://github.com/basil00/WinDivert | LGPL-3.0 / GPL-2.0 (see upstream) | `47104` | `6110BFA44667405179C3E15E12AF1B62037E447ED59B054B19042032995E6C7E` |
| `WinDivert64.sys` | WinDivert 64-bit driver | `2.2` | https://reqrypt.org/windivert.html | LGPL-3.0 / GPL-2.0 (see upstream) | `92120` | `E69B5BA3F0CD6CFB2983E442636E7F0B342B61B15264B0328317D4559C82CF50` |
| `version.dll` | discord-drover | — | https://github.com/hdrover/discord-drover | See upstream repository | `2351104` | `4EC839F1ECB25E7BEFB3A52D6CE521B0EC946DA860002EFEB527DEF045BD31C8` |
| `drover-packet.bin` | QUIC/UDP decoy payload for `drover` / `UdpDesyncService` | — | https://github.com/hdrover/discord-drover | See upstream repository | `1200` | `2FE18B3BD20807D36704D0B072092EE49AE84EDCA907A4420AB9A0F0F28FDDCF` |

Plain-text configuration files maintained in this repository:

- `src/Core/discord-list.txt` — Discord hostname list used by `DiscordShieldEngine.exe`
- `src/Core/drover.ini` — Local proxy configuration pointing `drover` to `http://127.0.0.1:1080`

## Verifying Hashes Locally

On Windows PowerShell:

```powershell
Get-ChildItem "src\Core" -File | Sort-Object Name | Get-FileHash -Algorithm SHA256
```
