// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub const APP_SIGNATURE: &str = "application/x-vnd.RenkuOS-Cast";

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const fn o_nofollow_nonblock() -> i32 {
    0x20000 | 0x800
}

#[cfg(target_os = "haiku")]
const fn o_nofollow_nonblock() -> i32 {
    0x0008_0000 | 0x0000_0080
}

#[cfg(not(any(all(target_os = "linux", target_arch = "x86_64"), target_os = "haiku")))]
const fn o_nofollow_nonblock() -> i32 {
    0
}

#[derive(Debug, Clone, Default)]
pub struct Catalog {
    entries: HashMap<String, String>,
}

impl Catalog {
    pub fn load_for_locale(locale: Option<&str>) -> Self {
        let lang = locale
            .map(normalize_lang)
            .or_else(|| std::env::var("LC_ALL").ok().map(|s| normalize_lang(&s)))
            .or_else(|| std::env::var("LANG").ok().map(|s| normalize_lang(&s)))
            .unwrap_or_else(|| "en".to_string());
        let path = PathBuf::from(format!(
            "/boot/system/data/locale/catalogs/{APP_SIGNATURE}/{lang}.catkeys"
        ));
        let mut opts = OpenOptions::new();
        opts.read(true).custom_flags(o_nofollow_nonblock());
        if let Ok(file) = opts.open(&path)
            && file.metadata().is_ok_and(|m| m.is_file())
        {
            let mut raw = Vec::new();
            if file.take(256 * 1024 + 1).read_to_end(&mut raw).is_ok() && raw.len() <= 256 * 1024 {
                return Self::parse(&String::from_utf8_lossy(&raw));
            }
        }
        Self::default()
    }

    pub fn parse(content: &str) -> Self {
        let mut entries = HashMap::new();
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() == 4 {
                entries.insert(parts[0].to_string(), parts[3].to_string());
            }
        }
        Self { entries }
    }

    pub fn tr<'a>(&'a self, key: &'a str) -> &'a str {
        self.entries.get(key).map(String::as_str).unwrap_or(key)
    }
}

fn normalize_lang(raw: &str) -> String {
    let base = raw.split(['.', '@', '_']).next().unwrap_or("en");
    match base.to_ascii_lowercase().as_str() {
        "fr" | "de" | "es" | "ja" | "en" => base.to_ascii_lowercase(),
        _ => "en".to_string(),
    }
}
