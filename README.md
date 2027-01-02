# RenkuCast

[![CI](https://github.com/ltouati/RenkuCast/actions/workflows/ci.yml/badge.svg)](https://github.com/ltouati/RenkuCast/actions/workflows/ci.yml)

Cast your RenkuOS screen to AirPlay and Google Cast TVs—or turn your RenkuOS desktop into a private LAN cast receiver.

![RenkuCast Send (Light)](docs/screenshots/light-send.png)

| Receive Mode (Dark) | Live Screen Mirroring |
| :---: | :---: |
| ![RenkuCast Receive Dark](docs/screenshots/dark-receive.png) | ![RenkuCast Live Mirroring](docs/screenshots/mirror-live.png) |

## What It Does

- **Send to AirPlay & Google Cast devices:** Discovers nearby TVs and receivers over your local Wi-Fi (using the shared [RenkuMdns](https://github.com/ltouati/RenkuMdns) daemon when running, with direct discovery fallback) and supports AirPlay 2 (with 4-digit PIN pairing), legacy AirPlay, and Google Cast v2.
- **Safe card selection & instant casting:** Single-clicking a device card selects it without accidentally starting a stream; click **Cast**, double-click the card, or press `Enter` when you are ready to mirror.
- **Receive on your desktop with explicit consent:** Choose **Off**, **Ask First** (with Accept/Decline prompts), or **Anyone on Wi-Fi** (protected by a rotatable 4-digit pairing PIN)—and use **Disconnect** to end an active incoming session without turning Receiver mode off.
- **Fast screen mirroring:** Uses Reverse-Venus hardware VA-API/KMS H.264 encoding when available, with pure-Rust H.264 HLS and MJPEG fallback so mirroring works even without GPU acceleration.
- **Clear status feedback & blinking PIN input:** Shows plain-language guidance for busy devices, wrong or expired PINs, and unsupported modes, with a blinking caret inside the 4-digit PIN prompt and one-shot banner timers that idle at **0 Hz**.
- **Native look & 5 languages:** Automatically matches your RenkuOS language (**English, French, German, Spanish, Japanese**), Light/Dark theme, and HiDPI font scaling.

## Quick Start

Download the latest `.hpkg` from [GitHub Releases](https://github.com/ltouati/RenkuCast/releases) and install it on RenkuOS (`x86_64`):

```bash
pkgman install -y renku_cast-<version>-1-x86_64.hpkg
```

Open **Cast** from Deskbar **Applications → Cast** or run `renku-cast` in Terminal.

## Keyboard Shortcuts

All `Alt+` shortcuts also accept `Ctrl` or `Cmd`.

| Shortcut | Action |
| :--- | :--- |
| `Alt+1` / `Alt+2` | Switch between **Send** and **Receive** tabs |
| `Up` / `Down` | Select a nearby device |
| `Enter` | Start or stop casting to the selected device (or confirm 4-digit PIN) |
| `F5` or `Alt+R` | Rescan nearby devices on **Send** tab |
| `0`–`9` / `Backspace` | Enter or edit digits in the AirPlay PIN dialog |
| `Esc` | Cancel PIN dialog, stop active cast, or decline incoming consent request |

---

<details>
<summary><strong>Command-Line Options</strong></summary>

```bash
# GUI launch options
renku-cast --receiver                              # Open on the Receive tab
renku-cast --receiver-mode <off|ask|network>       # Set initial Receiver access mode (default: off)
renku-cast --demo                                  # Populate sample devices & consent request
renku-cast --dark | --light                        # Force Dark or Light theme
renku-cast --locale <en|fr|de|es|ja>               # Override UI language

# Protocol diagnostics & CLI helpers
renku-cast --discover                              # Discover LAN AirPlay/Cast devices via mDNS
renku-cast --pair-airplay <ip[:port]>              # Probe & HAP-pair with an AirPlay 2 receiver
renku-cast --pair-airplay-pin <ip[:port]> <pin>    # Pair with PIN & test encrypted session
renku-cast --send-photo <ip[:port]> [pin]          # Send a test JPEG via AirPlay
renku-cast --cast-airplay2 <ip[:port]> <pin|saved> [secs]  # Test AirPlay 2 VideoV2 HLS streaming
renku-cast --test-castv2 <ip[:port]>               # Connect & query status/volume on Cast v2
renku-cast --mirror-castv2 <ip[:port]>             # Mirror screen to Cast v2 Default Media Receiver
renku-cast --test-receiver                         # Loopback self-test of ReceiverServer
renku-cast --test-screen-stream                    # Test screen capture stream & HTTP token guard
```

</details>

<details>
<summary><strong>Building from Source</strong></summary>

```bash
# Host unit & headless GPUI tests + Clippy
cargo test --target x86_64-unknown-linux-gnu
cargo clippy --target x86_64-unknown-linux-gnu --all-targets -- -D warnings

# Cross-compile & package .hpkg for RenkuOS x86_64
cargo build -Z build-std=std,panic_unwind --release --target x86_64-unknown-haiku
./scripts/build-hpkg.sh
```

</details>

<details>
<summary><strong>Architecture &amp; Privacy/Security</strong></summary>

- **Pure-Rust Protocol Stack (`#![forbid(unsafe_code)]`):** Hand-written AirPlay 2 / HAP (SRP6a 4-digit PIN pairing, Ed25519/X25519 + ChaCha20-Poly1305 encrypted transport), Cast v2 Protobuf over `rustls` TLS (`rustls-rustcrypto`), pure-Rust H.264 / HLS stream server, and mDNS discovery (`RenkuMdns` IPC + ephemeral fallback). Screen capture FFI is isolated in `crates/screen-grab`.
- **LAN-Only Receiver Policy:** Receiver mode defaults to **Off**, binds strictly to your local network, protects HTTP streams with per-session tokens, and requires explicit user acceptance or a rotatable 4-digit PIN before displaying incoming media.

</details>

## License

MIT — see [LICENSE](LICENSE).
