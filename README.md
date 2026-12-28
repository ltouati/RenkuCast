# RenkuCast

Pure-Rust (`#![forbid(unsafe_code)]`) **AirPlay** and **Google Cast** Sender & Receiver for **RenkuOS**, built with GPUI.

## Screenshots

| Send (Light) | Receive (Dark) |
|---|---|
| ![RenkuCast Send](docs/screenshots/light-send.png) | ![RenkuCast Receive](docs/screenshots/dark-receive.png) |

## Features

- **mDNS / DNS-SD Discovery & Advertising:** Uses the shared **[RenkuMdns](https://github.com/ltouati/RenkuMdns)** (`renku-mdnsd`) daemon when running (avoiding UDP `5353` conflicts with [RenkuAirPrint](https://github.com/ltouati/RenkuAirPrint)) with direct ephemeral-socket fallback.
- **AirPlay 2 & Legacy AirPlay:** HAP SRP6a 4-digit PIN pairing, Ed25519/X25519 + ChaCha20-Poly1305 session encryption, screen/photo casting, and LAN-only receiver mode with explicit user consent.
- **Google Cast (CASTV2):** Protobuf wire framing over `rustls` TLS (`rustls-rustcrypto`).
- **Native GPUI Interface:** Light & Dark themes, HiDPI support, and `.catkeys` localization.

## Build, Test & Package

```bash
# Host unit tests & lint on Linux
cargo test --target x86_64-unknown-linux-gnu
cargo clippy --target x86_64-unknown-linux-gnu --all-targets -- -D warnings

# Cross-compile for RenkuOS (x86_64-unknown-haiku)
cargo build -Z build-std=std,panic_unwind --release --target x86_64-unknown-haiku

# Package standalone .hpkg
./scripts/build-hpkg.sh
```

## License

MIT License — see [LICENSE](LICENSE).
