// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

mod ui;

use crate::ui::{CastTab, CastView};
use gpui::{AppContext, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use gpui_renku::RenkuPlatform;
use renku_cast::airplay_client::AirPlayClient;
use renku_cast::castv2_client::CastV2Client;
use renku_cast::i18n::{APP_SIGNATURE, Catalog};
use renku_cast::receiver::ReceiverMode;
use renku_cast::receiver_server::ReceiverServer;
use renku_cast::stream_server::ScreenStreamServer;
use renku_kit::HaikuTheme;
use std::net::Ipv4Addr;
use std::process::ExitCode;

fn print_help() {
    println!("Cast — Pure-Rust AirPlay 2 & Google Cast v2 Sender/Receiver for RenkuOS");
    println!();
    println!("Usage: renku-cast [options]");
    println!("  --receiver                 Open directly on the Receiver tab");
    println!("  --pair-airplay <ip[:port]> Probe & HAP-pair with an AirPlay 2 receiver");
    println!("  --test-castv2 <ip[:port]>  Connect over TLS & query status on Google Cast v2");
    println!("  --mirror-castv2 <ip[:port]> Launch Default Media Receiver & mirror live screen (8s)");
    println!("  --test-receiver            Run loopback self-test on RenkuCast Receiver");
    println!("  --demo                     Populate sample LAN devices & consent request");
    println!("  --dark / --light           Force Dark or Light theme");
    println!("  --locale <locale>          Override locale");
    println!("  -h, --help                 Show this help message");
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

fn main() -> ExitCode {
    let mut initial_tab = CastTab::Sender;
    let mut demo_mode = false;
    let mut force_dark: Option<bool> = None;
    let mut locale_override: Option<String> = None;
    let mut pair_airplay: Option<String> = None;
    let mut test_castv2: Option<String> = None;
    let mut mirror_castv2: Option<String> = None;
    let mut test_receiver = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--receiver" => initial_tab = CastTab::Receiver,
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
            other => {
                eprintln!("Error: unknown option '{other}' (use --help)");
                return ExitCode::FAILURE;
            }
        }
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
                    Err(e) => println!("[WARN] GET_STATUS: {e}"),
                }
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
                            for _ in 0..16 {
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

    if test_receiver {
        let mut srv = match ReceiverServer::start(0, ReceiverMode::CurrentNetwork, "RenkuOS".into()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[ERROR] Receiver start failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let port = srv.port;
        let play_res = AirPlayClient::send_legacy_play(
            Ipv4Addr::LOCALHOST,
            port,
            "http://127.0.0.1/test.mp4",
        );
        srv.shutdown();
        return match play_res {
            Ok(r) if r.status_code == 200 => {
                println!("[OK] RenkuCast Receiver loopback POST /play -> 200 OK (port {port})");
                ExitCode::SUCCESS
            }
            Ok(r) => {
                eprintln!("[ERROR] Receiver returned {}", r.status_line);
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("[ERROR] Receiver test failed: {e}");
                ExitCode::FAILURE
            }
        };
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
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Cast".into()),
                ..Default::default()
            }),
            focus: true,
            show: true,
            ..Default::default()
        };
        cx.open_window(options, move |window, cx| {
            window.set_rem_size(px(16.0 * ui_scale));
            cx.new(|cx| CastView::new(theme, catalog, initial_tab, demo_mode, window, cx))
        })
        .detach();
    });

    ExitCode::SUCCESS
}
