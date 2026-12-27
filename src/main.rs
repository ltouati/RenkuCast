// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

mod ui;

use crate::ui::{CastTab, CastView};
use gpui::{AppContext, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use gpui_renku::RenkuPlatform;
use renku_cast::i18n::{APP_SIGNATURE, Catalog};
use renku_kit::HaikuTheme;
use std::process::ExitCode;

fn print_help() {
    println!("RenkuCast — Pure-Rust AirPlay & Google Cast Sender/Receiver for RenkuOS");
    println!();
    println!("Usage: renku-cast [options]");
    println!("  --receiver           Open directly on the Receiver tab");
    println!("  --demo               Populate sample LAN devices & consent request");
    println!("  --dark / --light     Force Dark or Light theme");
    println!("  --locale <locale>    Override locale");
    println!("  -h, --help           Show this help message");
}

fn main() -> ExitCode {
    let mut initial_tab = CastTab::Sender;
    let mut demo_mode = false;
    let mut force_dark: Option<bool> = None;
    let mut locale_override: Option<String> = None;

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
            "--locale" => locale_override = args.next(),
            _ => {}
        }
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
        if let Some(dark) = force_dark {
            theme = if dark {
                HaikuTheme::dark()
            } else {
                HaikuTheme::light()
            };
        }
        let bounds = Bounds::centered(None, size(px(820.0), px(580.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("RenkuCast".into()),
                ..Default::default()
            }),
            focus: true,
            show: true,
            ..Default::default()
        };
        cx.open_window(options, move |window, cx| {
            cx.new(|cx| CastView::new(theme, catalog, initial_tab, demo_mode, window, cx))
        })
        .detach();
    });

    ExitCode::SUCCESS
}
