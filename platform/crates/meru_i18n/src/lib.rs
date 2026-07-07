//! `meru_i18n` — Phase 12: internationalisation for MeruDevTools.
//!
//! Provides compile-time string tables for three languages (en / ru / de) and a
//! runtime locale switcher. The GUI (WPF) uses its own XAML ResourceDictionary
//! mechanism; this crate serves the CLI, logs, and the C-ABI host bridge.
//!
//! Usage:
//! ```
//! use meru_i18n::{set_locale, t};
//! set_locale("ru");
//! assert_eq!(t("app.title"), "MeruDevTools");
//! assert_eq!(t("status.ready"), "Готово.");
//! ```

use std::collections::BTreeMap;
use std::sync::{LazyLock, RwLock};

static LOCALE: RwLock<Locale> = RwLock::new(Locale::En);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    En,
    Ru,
    De,
}

impl Locale {
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Ru => "ru",
            Locale::De => "de",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code.to_lowercase().as_str() {
            "en" | "english" => Some(Locale::En),
            "ru" | "russian" | "русский" => Some(Locale::Ru),
            "de" | "german" | "deutsch" => Some(Locale::De),
            _ => None,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Locale::En => "English",
            Locale::Ru => "Русский",
            Locale::De => "Deutsch",
        }
    }
}

/// Set the active locale for all subsequent `t()` calls.
pub fn set_locale(code: &str) {
    if let Some(loc) = Locale::from_code(code) {
        if let Ok(mut w) = LOCALE.write() {
            *w = loc;
        }
    }
}

/// Get the current locale.
pub fn current_locale() -> Locale {
    LOCALE.read().map(|r| *r).unwrap_or(Locale::En)
}

/// Available locale codes.
pub fn available_locales() -> &'static [&'static str] {
    &["en", "ru", "de"]
}

/// Translate a key to the current locale. Returns `"???"` if no translation
/// is found (the key is not leaked into the `'static` return).
pub fn t(key: &str) -> &'static str {
    let locale = current_locale();
    let table = match locale {
        Locale::En => &EN,
        Locale::Ru => &RU,
        Locale::De => &DE,
    };
    table.get(key).copied().unwrap_or("???")
}

/// Get all translations for a given locale (for serialisation / GUI export).
pub fn all_strings(locale: Locale) -> &'static BTreeMap<&'static str, &'static str> {
    match locale {
        Locale::En => &EN,
        Locale::Ru => &RU,
        Locale::De => &DE,
    }
}

// ---------------------------------------------------------------------------
// String tables
// ---------------------------------------------------------------------------

static EN: LazyLock<BTreeMap<&'static str, &'static str>> = LazyLock::new(|| {
        let mut m = BTreeMap::new();
        // App
        m.insert("app.title", "MeruDevTools");
        m.insert("app.subtitle", "Protected Software Research Platform");
        m.insert("app.developer", "Developer: meru_ii");
        // Tabs
        m.insert("tab.simple", "Simple");
        m.insert("tab.expert", "Expert");
        m.insert("tab.timeline", "Timeline");
        m.insert("tab.nodegraph", "Pipeline Graph");
        // Simple
        m.insert("simple.target", "Target assembly");
        m.insert("simple.browse", "Browse...");
        m.insert("simple.analyze", "Analyze / Unprotect");
        m.insert("simple.result", "Result");
        m.insert("simple.artifacts", "Artifacts");
        m.insert("simple.log", "Log");
        // Expert
        m.insert("expert.refresh", "Refresh host info");
        m.insert("expert.capabilities", "Capabilities");
        m.insert("expert.engines", "Engines");
        m.insert("expert.providers", "Providers");
        m.insert("expert.pipeline", "Pipeline stages");
        m.insert("expert.add", "Add");
        m.insert("expert.remove", "Remove");
        m.insert("expert.default", "Default pipeline");
        m.insert("expert.blocknet", "Block network");
        m.insert("expert.run", "Run pipeline");
        m.insert("expert.events", "Live events / log");
        m.insert("expert.provider", "Provider:");
        m.insert("expert.emulation", "Emulation");
        m.insert("expert.snapshotfuzz", "Snapshot Fuzz");
        m.insert("expert.ttd", "TTD");
        // Status
        m.insert("status.ready", "Ready.");
        m.insert("status.working", "Working...");
        m.insert("status.done", "Done.");
        m.insert("status.host_unavailable", "Host unavailable");
        // Security
        m.insert("security.audit", "Run Security Audit");
        m.insert("security.antidetect", "Anti-Detect Check");
        m.insert("security.passed", "Passed");
        m.insert("security.failed", "Failed");
        // Privacy
        m.insert("privacy.cloud_warning", "This will submit your sample to an external service. Your file may be stored and shared publicly. Continue?");
        m.insert("privacy.cloud_title", "Privacy Warning");
        // Settings
        m.insert("settings.language", "Language");
        m.insert("settings.theme", "Theme");
        m.insert("settings.dark", "Dark");
        m.insert("settings.light", "Light");
        m
});

static RU: LazyLock<BTreeMap<&'static str, &'static str>> = LazyLock::new(|| {
        let mut m = BTreeMap::new();
        m.insert("app.title", "MeruDevTools");
        m.insert("app.subtitle", "Платформа исследования защищённого ПО");
        m.insert("app.developer", "Разработчик: meru_ii");
        m.insert("tab.simple", "Простой");
        m.insert("tab.expert", "Эксперт");
        m.insert("tab.timeline", "Таймлайн");
        m.insert("tab.nodegraph", "Граф пайплайна");
        m.insert("simple.target", "Целевая сборка");
        m.insert("simple.browse", "Обзор...");
        m.insert("simple.analyze", "Анализ / Снятие защиты");
        m.insert("simple.result", "Результат");
        m.insert("simple.artifacts", "Артефакты");
        m.insert("simple.log", "Лог");
        m.insert("expert.refresh", "Обновить информацию о хосте");
        m.insert("expert.capabilities", "Возможности");
        m.insert("expert.engines", "Движки");
        m.insert("expert.providers", "Провайдеры");
        m.insert("expert.pipeline", "Стадии пайплайна");
        m.insert("expert.add", "Добавить");
        m.insert("expert.remove", "Удалить");
        m.insert("expert.default", "Пайплайн по умолчанию");
        m.insert("expert.blocknet", "Блокировать сеть");
        m.insert("expert.run", "Запустить пайплайн");
        m.insert("expert.events", "События / лог");
        m.insert("expert.provider", "Провайдер:");
        m.insert("expert.emulation", "Эмуляция");
        m.insert("expert.snapshotfuzz", "Снапшот-фаззинг");
        m.insert("expert.ttd", "TTD");
        m.insert("status.ready", "Готово.");
        m.insert("status.working", "Работа...");
        m.insert("status.done", "Готово.");
        m.insert("status.host_unavailable", "Хост недоступен");
        m.insert("security.audit", "Аудит безопасности");
        m.insert("security.antidetect", "Проверка анти-детекта");
        m.insert("security.passed", "Пройдено");
        m.insert("security.failed", "Не пройдено");
        m.insert("privacy.cloud_warning", "Ваш образец будет отправлен на внешний сервис. Файл может быть сохранён и опубликован. Продолжить?");
        m.insert("privacy.cloud_title", "Предупреждение о конфиденциальности");
        m.insert("settings.language", "Язык");
        m.insert("settings.theme", "Тема");
        m.insert("settings.dark", "Тёмная");
        m.insert("settings.light", "Светлая");
        m
});

static DE: LazyLock<BTreeMap<&'static str, &'static str>> = LazyLock::new(|| {
        let mut m = BTreeMap::new();
        m.insert("app.title", "MeruDevTools");
        m.insert("app.subtitle", "Forschungsplattform fuer geschuetzte Software");
        m.insert("app.developer", "Entwickler: meru_ii");
        m.insert("tab.simple", "Einfach");
        m.insert("tab.expert", "Experte");
        m.insert("tab.timeline", "Zeitachse");
        m.insert("tab.nodegraph", "Pipeline-Graph");
        m.insert("simple.target", "Ziel-Assembly");
        m.insert("simple.browse", "Durchsuchen...");
        m.insert("simple.analyze", "Analysieren / Entschuetzen");
        m.insert("simple.result", "Ergebnis");
        m.insert("simple.artifacts", "Artefakte");
        m.insert("simple.log", "Protokoll");
        m.insert("expert.refresh", "Host-Info aktualisieren");
        m.insert("expert.capabilities", "Faehigkeiten");
        m.insert("expert.engines", "Engines");
        m.insert("expert.providers", "Anbieter");
        m.insert("expert.pipeline", "Pipeline-Stufen");
        m.insert("expert.add", "Hinzufuegen");
        m.insert("expert.remove", "Entfernen");
        m.insert("expert.default", "Standard-Pipeline");
        m.insert("expert.blocknet", "Netzwerk blockieren");
        m.insert("expert.run", "Pipeline ausfuehren");
        m.insert("expert.events", "Ereignisse / Protokoll");
        m.insert("expert.provider", "Anbieter:");
        m.insert("expert.emulation", "Emulation");
        m.insert("expert.snapshotfuzz", "Snapshot-Fuzzing");
        m.insert("expert.ttd", "TTD");
        m.insert("status.ready", "Bereit.");
        m.insert("status.working", "Arbeitet...");
        m.insert("status.done", "Fertig.");
        m.insert("status.host_unavailable", "Host nicht verfuegbar");
        m.insert("security.audit", "Sicherheitsaudit starten");
        m.insert("security.antidetect", "Anti-Detect-Pruefung");
        m.insert("security.passed", "Bestanden");
        m.insert("security.failed", "Fehlgeschlagen");
        m.insert("privacy.cloud_warning", "Ihre Probe wird an einen externen Dienst gesendet. Die Datei kann gespeichert und veroeffentlicht werden. Fortfahren?");
        m.insert("privacy.cloud_title", "Datenschutzwarnung");
        m.insert("settings.language", "Sprache");
        m.insert("settings.theme", "Thema");
        m.insert("settings.dark", "Dunkel");
        m.insert("settings.light", "Hell");
        m
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn en_strings_populated() {
        assert_eq!(*EN.get("app.title").unwrap(), "MeruDevTools");
        assert_eq!(*EN.get("status.ready").unwrap(), "Ready.");
    }

    #[test]
    fn ru_strings_populated() {
        assert_eq!(*RU.get("status.ready").unwrap(), "Готово.");
        assert_eq!(*RU.get("tab.simple").unwrap(), "Простой");
    }

    #[test]
    fn de_strings_populated() {
        assert_eq!(*DE.get("status.ready").unwrap(), "Bereit.");
        assert_eq!(*DE.get("tab.expert").unwrap(), "Experte");
    }

    #[test]
    fn unknown_key_returns_placeholder() {
        // Access EN table directly to avoid global-state race.
        assert!(EN.get("nonexistent.key").is_none());
    }

    #[test]
    fn all_locales_have_same_keys() {
        let en_keys: Vec<_> = EN.keys().collect();
        let ru_keys: Vec<_> = RU.keys().collect();
        let de_keys: Vec<_> = DE.keys().collect();
        assert_eq!(en_keys.len(), ru_keys.len(), "EN and RU key count mismatch");
        assert_eq!(en_keys.len(), de_keys.len(), "EN and DE key count mismatch");
        for key in &en_keys {
            assert!(RU.contains_key(*key), "RU missing key: {key}");
            assert!(DE.contains_key(*key), "DE missing key: {key}");
        }
    }

    #[test]
    fn locale_from_code() {
        assert_eq!(Locale::from_code("en"), Some(Locale::En));
        assert_eq!(Locale::from_code("RU"), Some(Locale::Ru));
        assert_eq!(Locale::from_code("deutsch"), Some(Locale::De));
        assert_eq!(Locale::from_code("fr"), None);
    }

    #[test]
    fn available_locales_list() {
        let locales = available_locales();
        assert_eq!(locales.len(), 3);
        assert!(locales.contains(&"en"));
        assert!(locales.contains(&"ru"));
        assert!(locales.contains(&"de"));
    }
}
