// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=cpp/screen_grab.h");
    println!("cargo:rerun-if-changed=cpp/screen_grab.cpp");
    println!("cargo:rerun-if-changed=cpp/venus_h264.cpp");
    println!("cargo:rerun-if-env-changed=HAIKU_SYSROOT");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "haiku" {
        let sysroot = std::env::var("HAIKU_SYSROOT").ok();
        let mut build = cc::Build::new();
        build
            .cpp(true)
            .file("cpp/screen_grab.cpp")
            .file("cpp/venus_h264.cpp")
            .flag("-std=c++17")
            .flag("-O2");

        if let Some(ref sr) = sysroot {
            build.flag(format!("--sysroot={sr}"));
        }

        let candidates: Vec<PathBuf> = [
            sysroot
                .as_ref()
                .map(|sr| PathBuf::from(sr).join("boot/system/develop/headers")),
            sysroot
                .as_ref()
                .map(|sr| PathBuf::from(sr).join("system/develop/headers")),
            Some(PathBuf::from("/boot/system/develop/headers")),
            Some(PathBuf::from("/system/develop/headers")),
        ]
        .into_iter()
        .flatten()
        .collect();

        let headers_root = candidates
            .into_iter()
            .find(|p| p.join("os/interface/Screen.h").exists())
            .expect("Could not locate Haiku headers (set HAIKU_SYSROOT)");

        build
            .include(&headers_root)
            .include(headers_root.join("os"))
            .include(headers_root.join("os/app"))
            .include(headers_root.join("os/interface"))
            .include(headers_root.join("os/support"))
            .compile("renku_cast_screen_grab");
        println!("cargo:rustc-link-lib=be");
        println!("cargo:rustc-link-lib=stdc++");
    }
}
