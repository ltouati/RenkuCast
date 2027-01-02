// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_kit::{detect_system_locale, format_localized_single_pass, read_bounded_file_nofollow};
use std::collections::HashMap;
use std::path::PathBuf;

pub const APP_SIGNATURE: &str = "application/x-vnd.RenkuOS-Cast";

const MAX_CATALOG_BYTES: usize = 256 * 1024;

const EMBEDDED_EN: &str = include_str!("../data/catalogs/en.catkeys");
const EMBEDDED_FR: &str = include_str!("../data/catalogs/fr.catkeys");
const EMBEDDED_DE: &str = include_str!("../data/catalogs/de.catkeys");
const EMBEDDED_ES: &str = include_str!("../data/catalogs/es.catkeys");
const EMBEDDED_JA: &str = include_str!("../data/catalogs/ja.catkeys");

#[derive(Debug, Clone)]
pub struct Catalog {
    lang: String,
    entries: HashMap<String, String>,
}

impl Default for Catalog {
    fn default() -> Self {
        Self::parse_with_lang("en", EMBEDDED_EN)
    }
}

impl Catalog {
    pub fn load_for_locale(locale: Option<&str>) -> Self {
        let detected = detect_system_locale(locale);
        let lang = match detected.as_str() {
            "fr" | "de" | "es" | "ja" | "en" => detected,
            _ => "en".to_string(),
        };
        let mut catalog = Self::parse_with_lang(&lang, embedded_catalog_for(&lang));
        let path = PathBuf::from(format!(
            "/boot/system/data/locale/catalogs/{APP_SIGNATURE}/{lang}.catkeys"
        ));
        if let Ok(raw) = read_bounded_file_nofollow(&path, MAX_CATALOG_BYTES) {
            catalog.overlay(&raw);
        }
        catalog
    }

    pub fn parse(content: &str) -> Self {
        Self::parse_with_lang("en", content)
    }

    fn parse_with_lang(lang: &str, content: &str) -> Self {
        let mut catalog = Self {
            lang: lang.to_string(),
            entries: HashMap::new(),
        };
        catalog.overlay(content);
        catalog
    }

    pub fn overlay(&mut self, content: &str) {
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() == 4 {
                self.entries.insert(parts[0].to_string(), parts[3].to_string());
            }
        }
    }

    pub fn lang(&self) -> &str {
        &self.lang
    }

    pub fn tr<'a>(&'a self, key: &'a str) -> &'a str {
        self.entries.get(key).map(String::as_str).unwrap_or(key)
    }

    pub fn tr_fmt(&self, key: &str, pairs: &[(&str, &str)]) -> String {
        format_localized_single_pass(self.tr(key), pairs)
    }
}

fn embedded_catalog_for(lang: &str) -> &'static str {
    match lang {
        "fr" => EMBEDDED_FR,
        "de" => EMBEDDED_DE,
        "es" => EMBEDDED_ES,
        "ja" => EMBEDDED_JA,
        _ => EMBEDDED_EN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_all_five_locales_with_bcp47_and_posix_tags() {
        let fr = Catalog::load_for_locale(Some("fr-FR"));
        assert_eq!(fr.lang(), "fr");
        assert_eq!(fr.tr("Send"), "Diffuser");
        assert_eq!(fr.tr("Receive"), "Recevoir");
        assert_eq!(fr.tr("Disconnect"), "Déconnecter");
        assert_eq!(fr.tr("Screen Mirroring"), "Recopie d’écran");

        let de = Catalog::load_for_locale(Some("de_DE.UTF-8"));
        assert_eq!(de.lang(), "de");
        assert_eq!(de.tr("Send"), "Senden");
        assert_eq!(de.tr("Disconnect"), "Trennen");

        let es = Catalog::load_for_locale(Some("es-ES"));
        assert_eq!(es.lang(), "es");
        assert_eq!(es.tr("Send"), "Enviar");
        assert_eq!(es.tr("Disconnect"), "Desconectar");

        let ja = Catalog::load_for_locale(Some("ja_JP"));
        assert_eq!(ja.lang(), "ja");
        assert_eq!(ja.tr("Send"), "送信");
        assert_eq!(ja.tr("Disconnect"), "切断");

        let en = Catalog::load_for_locale(Some("en-US"));
        assert_eq!(en.lang(), "en");
        assert_eq!(en.tr("Send"), "Send");

        let fallback = Catalog::load_for_locale(Some("../../etc/passwd"));
        assert_eq!(fallback.lang(), "en");
        assert_eq!(fallback.tr("Send"), "Send");
    }

    #[test]
    fn all_five_catalogs_share_key_parity_and_contain_no_drm_jargon() {
        let en = Catalog::parse(EMBEDDED_EN);
        assert!(en.entries.len() >= 50);
        for (lang, raw) in [
            ("en", EMBEDDED_EN),
            ("fr", EMBEDDED_FR),
            ("de", EMBEDDED_DE),
            ("es", EMBEDDED_ES),
            ("ja", EMBEDDED_JA),
        ] {
            assert!(
                !raw.to_ascii_lowercase().contains("fairplay"),
                "{lang}.catkeys must not expose FairPlay DRM jargon"
            );
            let cat = Catalog::parse(raw);
            for key in en.entries.keys() {
                assert!(
                    cat.entries.contains_key(key),
                    "{lang}.catkeys is missing translation key: {key:?}"
                );
            }
        }
    }

    #[test]
    fn tr_fmt_performs_single_pass_substitution_without_reexpansion() {
        let fr = Catalog::load_for_locale(Some("fr-FR"));
        assert_eq!(
            fr.tr_fmt("Device is busy — wait ~{n} min and try again.", &[("{n}", "3")]),
            "L’appareil est occupé — patientez ~3 min et réessayez."
        );
        let safe = fr.tr_fmt("AirPlay — {peer}", &[("{peer}", "TV {n}")]);
        assert_eq!(safe, "AirPlay — TV {n}");
    }

    #[test]
    fn disk_overlay_preserves_embedded_keys_while_overriding_specified_entries() {
        let mut cat = Catalog::load_for_locale(Some("fr-FR"));
        cat.overlay("1\tfr\tapplication/x-vnd.RenkuOS-Cast\t0\nSend\tCast\t\tEnvoyer\n");
        assert_eq!(cat.tr("Send"), "Envoyer");
        assert_eq!(cat.tr("Receive"), "Recevoir");
    }
}
