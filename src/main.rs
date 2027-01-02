// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

mod ui;

use crate::ui::{CastTab, CastView};
use gpui::{AppContext, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use gpui_renku::RenkuPlatform;
use renku_cast::airplay_client::AirPlayClient;
use renku_cast::castv2_client::CastV2Client;
use renku_cast::hap::AirPlayPairingStore;
use renku_cast::i18n::{APP_SIGNATURE, Catalog};
use renku_cast::mdns::discover_lan_devices;
use renku_cast::receiver::ReceiverMode;
use renku_cast::receiver_server::ReceiverServer;
use renku_cast::stream_server::{ScreenStreamServer, encode_screen_jpeg};
use renku_kit::HaikuTheme;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::process::ExitCode;
use std::time::Duration;

fn print_help() {
    println!("Cast — Pure-Rust AirPlay 2 & Google Cast v2 Sender/Receiver for RenkuOS");
    println!();
    println!("Usage: renku-cast [options]");
    println!("  --receiver                          Open directly on the Receiver tab");
    println!("  --receiver-mode <off|ask|network>   Set initial Receiver access mode (default: off)");
    println!("  --send-photo <ip[:port]> [pin]      HAP-pair & send a test JPEG via PUT /photo (no stop)");
    println!("  --pair-airplay <ip[:port]>          Probe & HAP-pair with an AirPlay 2 receiver");
    println!("  --pair-airplay-pin <ip[:port]> <p>  Pair with PIN & test encrypted photo/play/stop");
    println!("  --cast-airplay2 <ip[:port]> <pin|saved> [secs]  Test AirPlay 2 VideoV2 HLS (SETUP type 130 + /command)");
    println!("  --test-castv2 <ip[:port]>           Connect over TLS, status & volume on Cast v2");
    println!("  --mirror-castv2 <ip[:port]>         Launch Default Media Receiver & mirror screen");
    println!("  --test-receiver                     Run full loopback self-test on ReceiverServer");
    println!("  --test-screen-stream                Test live screen JPEG grab & HTTP token guard");
    println!("  --test-gui-capture-quit             Test GUI BApplication screen capture + clean quit");
    println!("  --discover                          Discover LAN AirPlay/Cast devices via mDNS");
    println!("  --demo                              Populate sample LAN devices & consent request");
    println!("  --dark / --light                    Force Dark or Light theme");
    println!("  --locale <locale>                   Override locale");
    println!("  -h, --help                          Show this help message");
}

fn parse_ip_port(spec: &str, default_port: u16) -> Result<(Ipv4Addr, u16), String> {
    if let Some((ip_s, port_s)) = spec.split_once(':') {
        let ip = ip_s.parse::<Ipv4Addr>().map_err(|e| format!("invalid IP: {e}"))?;
        let port = port_s.parse::<u16>().map_err(|e| format!("invalid port: {e}"))?;
        Ok((ip, port))
    } else {
        let ip = spec.parse::<Ipv4Addr>().map_err(|e| format!("invalid IP: {e}"))?;
        Ok((ip, default_port))
    }
}

fn encode_synthetic_test_jpeg() -> Result<Vec<u8>, String> {
    let w = 160u16;
    let h = 120u16;
    let mut rgb = vec![0u8; usize::from(w) * usize::from(h) * 3];
    for y in 0..usize::from(h) {
        for x in 0..usize::from(w) {
            let idx = (y * usize::from(w) + x) * 3;
            rgb[idx] = ((x * 255) / usize::from(w)) as u8;
            rgb[idx + 1] = ((y * 255) / usize::from(h)) as u8;
            rgb[idx + 2] = 0x70;
        }
    }
    let mut out = Vec::new();
    let encoder = jpeg_encoder::Encoder::new(&mut out, 75);
    encoder
        .encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb)
        .map_err(|e| format!("JPEG encode failed: {e}"))?;
    Ok(out)
}

fn main() -> ExitCode {
    let mut initial_tab = CastTab::Sender;
    let mut initial_receiver_mode = ReceiverMode::Off;
    let mut demo_mode = false;
    let mut force_dark: Option<bool> = None;
    let mut locale_override: Option<String> = None;
    let mut pair_airplay: Option<String> = None;
    let mut pair_airplay_pin: Option<(String, String)> = None;
    let mut cast_airplay2: Option<(String, String, u64)> = None;
    let mut send_photo: Option<(String, Option<String>)> = None;
    let mut test_castv2: Option<String> = None;
    let mut mirror_castv2: Option<String> = None;
    let mut test_receiver = false;
    let mut test_screen_stream = false;
    let mut test_gui_capture_quit = false;
    let mut discover_only = false;

    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--receiver" => initial_tab = CastTab::Receiver,
            "--receiver-mode" => match args.next().as_deref() {
                Some("off") => initial_receiver_mode = ReceiverMode::Off,
                Some("ask") => initial_receiver_mode = ReceiverMode::AskFirst,
                Some("network") => initial_receiver_mode = ReceiverMode::CurrentNetwork,
                _ => {
                    eprintln!("Error: --receiver-mode requires off, ask, or network");
                    return ExitCode::FAILURE;
                }
            },
            "--send-photo" => match args.next() {
                Some(target) => {
                    let pin = args
                        .peek()
                        .is_some_and(|next| !next.starts_with('-'))
                        .then(|| args.next().unwrap_or_default());
                    send_photo = Some((target, pin));
                }
                None => {
                    eprintln!("Error: --send-photo requires <ip[:port]> [pin]");
                    return ExitCode::FAILURE;
                }
            },
            "--demo" => demo_mode = true,
            "--dark" => force_dark = Some(true),
            "--light" => force_dark = Some(false),
            "--locale" => match args.next() {
                Some(v) => locale_override = Some(v),
                None => {
                    eprintln!("Error: --locale requires a value");
                    return ExitCode::FAILURE;
                }
            },
            "--pair-airplay" => match args.next() {
                Some(v) => pair_airplay = Some(v),
                None => {
                    eprintln!("Error: --pair-airplay requires <ip[:port]>");
                    return ExitCode::FAILURE;
                }
            },
            "--pair-airplay-pin" => match (args.next(), args.next()) {
                (Some(t), Some(p)) => pair_airplay_pin = Some((t, p)),
                _ => {
                    eprintln!("Error: --pair-airplay-pin requires <ip[:port]> <pin>");
                    return ExitCode::FAILURE;
                }
            },
            "--cast-airplay2" => match (args.next(), args.next()) {
                (Some(t), Some(p)) => {
                    let hold = args
                        .peek()
                        .and_then(|s| s.parse::<u64>().ok())
                        .map(|v| {
                            let _ = args.next();
                            v.min(300)
                        })
                        .unwrap_or(0);
                    cast_airplay2 = Some((t, p, hold));
                }
                _ => {
                    eprintln!("Error: --cast-airplay2 requires <ip[:port]> <pin|saved> [secs]");
                    return ExitCode::FAILURE;
                }
            },
            "--test-castv2" => match args.next() {
                Some(v) => test_castv2 = Some(v),
                None => {
                    eprintln!("Error: --test-castv2 requires <ip[:port]>");
                    return ExitCode::FAILURE;
                }
            },
            "--mirror-castv2" => match args.next() {
                Some(v) => mirror_castv2 = Some(v),
                None => {
                    eprintln!("Error: --mirror-castv2 requires <ip[:port]>");
                    return ExitCode::FAILURE;
                }
            },
            "--test-receiver" => test_receiver = true,
            "--test-screen-stream" => test_screen_stream = true,
            "--test-gui-capture-quit" => test_gui_capture_quit = true,
            "--discover" => discover_only = true,
            other => {
                eprintln!("Error: unknown option '{other}' (use --help)");
                return ExitCode::FAILURE;
            }
        }
    }

    if discover_only {
        let devices = discover_lan_devices(Duration::from_secs(2));
        for d in &devices {
            println!(
                "[DEVICE] name={} proto={} ip={} port={}",
                d.name,
                d.protocol.label(),
                d.ip,
                d.port
            );
        }
        println!("[OK] discovered {} device(s)", devices.len());
        return ExitCode::SUCCESS;
    }

    if let Some((target, pin)) = send_photo {
        let (ip, port) = match parse_ip_port(&target, 7000) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut client = match pin {
            Some(p) => {
                let pending = match AirPlayClient::begin_hap_pin_pairing(ip, port) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("[ERROR] begin_hap_pin_pairing failed: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match pending.finish_with_pin(&p) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("[ERROR] finish_with_pin failed: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            None => match AirPlayClient::connect_hap_transient(ip, port, None) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[ERROR] connect_hap_transient failed: {e}");
                    return ExitCode::FAILURE;
                }
            },
        };
        let jpeg = match encode_synthetic_test_jpeg() {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        match client.send_photo(&jpeg) {
            Ok(r) if r.status_code == 200 => {
                println!(
                    "[OK] Sent encrypted PUT /photo to {ip}:{port} ({} bytes, {})",
                    jpeg.len(),
                    r.status_line
                );
                return ExitCode::SUCCESS;
            }
            Ok(r) => {
                eprintln!("[ERROR] PUT /photo returned {}", r.status_line);
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("[ERROR] PUT /photo failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some((target, pin, hold_secs)) = cast_airplay2 {
        let (ip, port) = match parse_ip_port(&target, 7000) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut client = if pin == "saved" {
            let Some(dev_id) = AirPlayClient::probe_device_info(ip, port).and_then(|i| i.device_id)
            else {
                eprintln!("[ERROR] could not read deviceID from GET /info on {ip}:{port}");
                return ExitCode::FAILURE;
            };
            let Some(creds) = AirPlayPairingStore::load(&dev_id) else {
                eprintln!("[ERROR] no saved pairing credentials for deviceID {dev_id}");
                return ExitCode::FAILURE;
            };
            match AirPlayClient::connect_hap_verify(ip, port, &creds) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[ERROR] connect_hap_verify failed: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            let pending = match AirPlayClient::begin_hap_pin_pairing(ip, port) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[ERROR] begin_hap_pin_pairing failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match pending.finish_with_pin(&pin) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[ERROR] finish_with_pin failed: {e}");
                    return ExitCode::FAILURE;
                }
            }
        };
        let mut srv = match ScreenStreamServer::start(ip, 6) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[ERROR] ScreenStreamServer start failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        if let Some(hw) = srv.enable_hls_hardware() {
            println!("[INFO] HLS hardware encoder active: {hw}");
        }
        let jpeg = encode_screen_jpeg(160, 120, 60).unwrap_or_else(|_| vec![0xFF, 0xD8, 0xFF, 0xD9]);
        let photo_status = client.send_photo(&jpeg).map(|r| r.status_code).unwrap_or(501);
        println!("[INFO] PUT /photo status={photo_status}; starting AirPlay 2 VideoV2 HLS");
        let ap2 = match client.start_airplay2_video_url(srv.local_ip, &srv.hls_url) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[ERROR] start_airplay2_video_url failed: {e}");
                srv.shutdown();
                return ExitCode::FAILURE;
            }
        };
        let started = std::time::Instant::now();
        loop {
            match client.send_feedback(&ap2) {
                Ok(fb) => {
                    if std::env::var_os("RENKU_CAST_TRACE_HLS").is_some()
                        && let Ok(val) = plist::from_bytes::<plist::Value>(&fb.body)
                    {
                        eprintln!(
                            "[feedback t={:.1}s] {val:?}",
                            started.elapsed().as_secs_f32()
                        );
                    }
                }
                Err(e) => {
                    eprintln!("[ERROR] POST /feedback failed: {e}");
                    client.stop_airplay2_video(ap2);
                    srv.shutdown();
                    return ExitCode::FAILURE;
                }
            }
            if ap2.is_ended() {
                println!("[INFO] receiver ended playback at {:.1}s", started.elapsed().as_secs_f32());
                break;
            }
            if started.elapsed() >= Duration::from_secs(hold_secs) {
                break;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        client.stop_airplay2_video(ap2);
        srv.shutdown();
        println!("[OK] AirPlay 2 VideoV2 HLS (SETUP type 130 + EventChannel + /command + feedback + TEARDOWN) succeeded");
        return ExitCode::SUCCESS;
    }

    if let Some((target, pin)) = pair_airplay_pin {
        let (ip, port) = match parse_ip_port(&target, 7000) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        let pending = match AirPlayClient::begin_hap_pin_pairing(ip, port) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ERROR] begin_hap_pin_pairing failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let (mut client, creds) = match pending.finish_with_pin_and_creds(&pin) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] finish_with_pin_and_creds failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        println!(
            "[OK] PIN pairing (M1-M6 + Pair-Verify) succeeded on {ip}:{port} (encrypted={})",
            client.is_encrypted()
        );
        if let Err(e) = client.send_options() {
            eprintln!("[ERROR] encrypted OPTIONS failed: {e}");
            return ExitCode::FAILURE;
        }
        let jpeg = encode_screen_jpeg(160, 120, 60).unwrap_or_else(|_| vec![0xFF, 0xD8, 0xFF, 0xD9]);
        if let Err(e) = client.send_photo(&jpeg) {
            eprintln!("[ERROR] encrypted PUT /photo failed: {e}");
            return ExitCode::FAILURE;
        }
        if let Err(e) = client.send_play("http://127.0.0.1/e2e.mp4", 0.0) {
            eprintln!("[ERROR] encrypted POST /play failed: {e}");
            return ExitCode::FAILURE;
        }
        if let Err(e) = client.send_stop() {
            eprintln!("[ERROR] encrypted POST /stop failed: {e}");
            return ExitCode::FAILURE;
        }
        drop(client);
        // Also verify zero-PIN reconnect using the persisted HapCredentials via POST /pair-verify
        let mut reconnected = match AirPlayClient::connect_hap_verify(ip, port, &creds) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[ERROR] zero-PIN connect_hap_verify failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = reconnected.send_options() {
            eprintln!("[ERROR] reconnected OPTIONS failed: {e}");
            return ExitCode::FAILURE;
        }
        println!("[OK] Encrypted OPTIONS + photo + play + stop + zero-PIN Pair-Verify reconnect succeeded");
        return ExitCode::SUCCESS;
    }

    if let Some(target) = pair_airplay {
        let (ip, port) = match parse_ip_port(&target, 7000) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        match AirPlayClient::probe_info(ip, port) {
            Ok(info) => println!("[OK] GET /info -> {} ({} bytes)", info.status_line, info.body.len()),
            Err(e) => eprintln!("[WARN] GET /info: {e}"),
        }
        return match AirPlayClient::connect_hap_transient(ip, port, None) {
            Ok(mut client) => {
                println!(
                    "[OK] AirPlay 2 HAP Transient Pairing succeeded with {ip}:{port} (encrypted={})",
                    client.is_encrypted()
                );
                match client.send_options() {
                    Ok(resp) => println!("[OK] Encrypted OPTIONS * -> {}", resp.status_line),
                    Err(e) => println!("[INFO] Post-pair OPTIONS: {e}"),
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[ERROR] AirPlay 2 HAP pairing failed: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(target) = test_castv2 {
        let (ip, port) = match parse_ip_port(&target, 8009) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        return match CastV2Client::connect(ip, port) {
            Ok(mut client) => {
                println!("[OK] Google Cast v2 TLS + CONNECT + PING/PONG succeeded on {ip}:{port}");
                match client.get_status() {
                    Ok(status) => println!("[OK] RECEIVER_STATUS: {status}"),
                    Err(e) => {
                        eprintln!("[ERROR] GET_STATUS: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                if let Err(e) = client.set_volume(0.65) {
                    eprintln!("[ERROR] SET_VOLUME: {e}");
                    return ExitCode::FAILURE;
                }
                println!("[OK] SET_VOLUME 0.65 sent");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[ERROR] CastV2 connect failed: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(target) = mirror_castv2 {
        let (ip, port) = match parse_ip_port(&target, 8009) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut srv = match ScreenStreamServer::start(ip, 6) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[ERROR] Screen stream server failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        println!("[OK] Screen stream serving at {}", srv.mjpeg_url);
        let res = match CastV2Client::connect(ip, port) {
            Ok(mut client) => match client.launch_default_media_receiver() {
                Ok(tid) => {
                    println!("[OK] Launched Default Media Receiver (transportId={tid})");
                    match client.load_media_and_confirm(
                        &srv.mjpeg_url,
                        "image/jpeg",
                        "RenkuOS Screen",
                    ) {
                        Ok(status) => {
                            println!("[OK] LOAD accepted: {status}");
                            for _ in 0..4 {
                                std::thread::sleep(std::time::Duration::from_millis(500));
                                if client.keepalive_tick().is_err() {
                                    break;
                                }
                            }
                            let _ = client.stop_active_app();
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("[ERROR] {e}");
                            let _ = client.stop_active_app();
                            ExitCode::FAILURE
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[ERROR] LAUNCH failed: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("[ERROR] CastV2 connect failed: {e}");
                ExitCode::FAILURE
            }
        };
        srv.shutdown();
        return res;
    }

    if test_screen_stream {
        let jpeg = match encode_screen_jpeg(320, 240, 70) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[ERROR] encode_screen_jpeg failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        if jpeg.len() < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 {
            eprintln!("[ERROR] invalid JPEG header from screen capture");
            return ExitCode::FAILURE;
        }
        let mut srv = match ScreenStreamServer::start(Ipv4Addr::LOCALHOST, 4) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[ERROR] ScreenStreamServer start failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let hw_backend = srv.enable_hls_hardware();
        if hw_backend.is_some() {
            let wait_start = std::time::Instant::now();
            while !srv.has_ready_hw_gop() && wait_start.elapsed() < Duration::from_millis(1600) {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let snap_path = srv
            .mjpeg_url
            .split('/')
            .skip(3)
            .collect::<Vec<_>>()
            .join("/")
            .replace("screen.mjpg", "screen.jpg");
        let port = srv.port;
        let fetch = |path: &str| -> Result<Vec<u8>, String> {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .map_err(|e| format!("connect: {e}"))?;
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            write!(s, "GET /{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .map_err(|e| format!("write: {e}"))?;
            let mut out = Vec::new();
            s.read_to_end(&mut out).map_err(|e| format!("read: {e}"))?;
            Ok(out)
        };
        let ok_resp = fetch(&snap_path);
        let bad_resp = fetch("invalid-token/screen.jpg");
        let hls_path = snap_path.replace("screen.jpg", "stream.m3u8");
        let seg_path = snap_path.replace("screen.jpg", "seg-1.ts");
        let hls_resp = fetch(&hls_path);
        let seg_resp = fetch(&seg_path);
        srv.shutdown();
        match (ok_resp, bad_resp, hls_resp, seg_resp) {
            (Ok(ok_b), Ok(bad_b), Ok(hls_b), Ok(seg_b))
                if ok_b.starts_with(b"HTTP/1.1 200")
                    && ok_b.windows(2).any(|w| w == [0xFF, 0xD8])
                    && bad_b.starts_with(b"HTTP/1.1 404")
                    && hls_b.starts_with(b"HTTP/1.1 200")
                    && hls_b.windows(7).any(|w| w == b"#EXTM3U")
                    && seg_b.starts_with(b"HTTP/1.1 200")
                    && seg_b.windows(4).any(|w| w == b"\r\n\r\n") =>
            {
                let sep = seg_b.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(0);
                let ts_body = &seg_b[sep + 4..];
                if ts_body.is_empty()
                    || !ts_body.len().is_multiple_of(188)
                    || ts_body[0] != 0x47
                    || ts_body.len() > 128 * 1024
                {
                    eprintln!(
                        "[ERROR] Invalid or uncompressed MPEG-TS HLS segment ({} bytes)",
                        ts_body.len()
                    );
                    return ExitCode::FAILURE;
                }
                println!(
                    "[OK] ScreenStreamServer live screen JPEG ({} bytes) + HLS MPEG-TS ({} bytes, backend={}) + bad-token 404 verified",
                    jpeg.len(),
                    ts_body.len(),
                    hw_backend.as_deref().unwrap_or("sw-h264")
                );
                return ExitCode::SUCCESS;
            }
            (a, b, c, d) => {
                eprintln!(
                    "[ERROR] ScreenStreamServer check failed: ok={:?} bad={:?} hls={:?} seg={:?}",
                    a.map(|v| v.len()),
                    b.map(|v| v.len()),
                    c.map(|v| v.len()),
                    d.map(|v| v.len())
                );
                return ExitCode::FAILURE;
            }
        }
    }

    if test_receiver {
        let mut srv = match ReceiverServer::start(0, ReceiverMode::CurrentNetwork, "RenkuOS".into()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[ERROR] Receiver start failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let port = srv.port;
        let run_checks = || -> Result<(), String> {
            let info = AirPlayClient::probe_info(Ipv4Addr::LOCALHOST, port)?;
            if info.status_code != 200 || info.body.is_empty() {
                return Err(format!("GET /info bad status {}", info.status_line));
            }
            let play = AirPlayClient::send_legacy_play(
                Ipv4Addr::LOCALHOST,
                port,
                "http://127.0.0.1/test.mp4",
            )?;
            if play.status_code != 200 {
                return Err(format!("legacy /play returned {}", play.status_line));
            }
            let mut cli = AirPlayClient::connect_hap_transient(Ipv4Addr::LOCALHOST, port, None)?;
            if !cli.is_encrypted() {
                return Err("expected encrypted HAP channel on loopback receiver".into());
            }
            let opt = cli.send_options()?;
            if opt.status_code != 200 {
                return Err(format!("encrypted OPTIONS returned {}", opt.status_line));
            }
            let jpeg = encode_screen_jpeg(128, 96, 60).unwrap_or_else(|_| vec![0xFF, 0xD8, 0xFF, 0xD9]);
            let ph_ok = cli.send_photo(&jpeg)?;
            if ph_ok.status_code != 200 {
                return Err(format!("valid PUT /photo returned {}", ph_ok.status_line));
            }
            // Test server-side 415 Unsupported Media Type directly over HTTP
            {
                let mut raw = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                    .map_err(|e| format!("raw connect for 415 check: {e}"))?;
                let _ = raw.set_read_timeout(Some(Duration::from_secs(5)));
                let bad_body = b"NOT_AN_IMAGE_PAYLOAD";
                write!(
                    raw,
                    "PUT /photo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bad_body.len()
                )
                .map_err(|e| format!("write 415 req: {e}"))?;
                raw.write_all(bad_body).map_err(|e| format!("write 415 body: {e}"))?;
                let mut resp = [0u8; 256];
                let n = raw.read(&mut resp).map_err(|e| format!("read 415 resp: {e}"))?;
                if !resp[..n].starts_with(b"HTTP/1.1 415") {
                    return Err(format!(
                        "invalid PUT /photo expected HTTP/1.1 415, got {:?}",
                        String::from_utf8_lossy(&resp[..n.min(64)])
                    ));
                }
            }
            let stop_r = cli.send_stop()?;
            if stop_r.status_code != 200 {
                return Err(format!("POST /stop returned {}", stop_r.status_line));
            }
            srv.set_mode(ReceiverMode::Off);
            let off_r = AirPlayClient::send_legacy_play(
                Ipv4Addr::LOCALHOST,
                port,
                "http://127.0.0.1/test.mp4",
            )?;
            if off_r.status_code != 403 {
                return Err(format!("ReceiverMode::Off expected 403, got {}", off_r.status_code));
            }
            Ok(())
        };
        let res = run_checks();
        srv.shutdown();
        return match res {
            Ok(()) => {
                println!(
                    "[OK] RenkuCast Receiver full loopback self-test passed (info, legacy /play, HAP SRP-6a encrypted OPTIONS/photo 200+415/stop, Off 403 on port {port})"
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[ERROR] Receiver self-test failed: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if test_gui_capture_quit {
        let platform = match RenkuPlatform::new(APP_SIGNATURE) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ERROR] RenkuPlatform init failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let captured_ok = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let captured_cb = std::sync::Arc::clone(&captured_ok);
        Application::with_platform(platform).run(move |cx| {
            cx.on_app_quit(|_| {
                renku_screen_grab::shutdown_screen_cache();
                async {}
            })
            .detach();
            if let Ok(jpeg) = encode_screen_jpeg(320, 240, 70)
                && jpeg.len() >= 4
                && jpeg[0] == 0xFF
                && jpeg[1] == 0xD8
                && let Ok(mut srv) = ScreenStreamServer::start(Ipv4Addr::LOCALHOST, 4)
            {
                let _ = srv.enable_hls_hardware();
                srv.shutdown();
                // Trigger one more capture right before quitting so gCachedBitmap is populated at quit time.
                if encode_screen_jpeg(320, 240, 70).is_ok() {
                    captured_cb.store(true, std::sync::atomic::Ordering::Release);
                }
            }
            cx.quit();
        });
        if !captured_ok.load(std::sync::atomic::Ordering::Acquire) {
            eprintln!("[ERROR] GUI capture-then-quit self-test failed to capture screen");
            return ExitCode::FAILURE;
        }
        println!("[OK] GUI BApplication screen capture + clean quit verified");
        return ExitCode::SUCCESS;
    }

    let catalog = Catalog::load_for_locale(locale_override.as_deref());
    let platform = match RenkuPlatform::new(APP_SIGNATURE) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to initialize RenkuPlatform: {e}");
            return ExitCode::FAILURE;
        }
    };

    Application::with_platform(platform).run(move |cx| {
        let mut theme = HaikuTheme::from_system();
        let sys_plain = theme.plain_font_size;
        let sys_bold = theme.bold_font_size;
        if let Some(dark) = force_dark {
            theme = if dark {
                HaikuTheme::dark()
            } else {
                HaikuTheme::light()
            };
            theme.plain_font_size = sys_plain;
            theme.bold_font_size = sys_bold;
        }
        let ui_scale = (theme.plain_font_size / 12.0).clamp(1.0, 2.0);
        let bounds = Bounds::centered(
            None,
            size(px((460.0 * ui_scale).round()), px((440.0 * ui_scale).round())),
            cx,
        );
        let window_title: gpui::SharedString = catalog.tr("Cast").to_string().into();
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some(window_title),
                ..Default::default()
            }),
            focus: true,
            show: true,
            ..Default::default()
        };
        cx.open_window(options, move |window, cx| {
            window.set_rem_size(px(16.0 * ui_scale));
            cx.new(|cx| {
                CastView::new(
                    theme,
                    catalog,
                    initial_tab,
                    initial_receiver_mode,
                    demo_mode,
                    window,
                    cx,
                )
            })
        })
        .detach();
    });

    ExitCode::SUCCESS
}
