using System.Windows;

namespace MeruDevTools.Gui.Wpf;

/// <summary>
/// Manages runtime language switching (Phase 12, plan §12: ru/de/en localization).
/// Loads a ResourceDictionary from Resources/Localization/Strings.{lang}.xaml and
/// replaces the active localization dictionary in Application.Resources.
/// </summary>
public static class LocalizationManager
{
    private const string DictionaryPrefix = "Resources/Localization/Strings.";
    private const string DictionarySuffix = ".xaml";

    /// <summary>Currently active language code ("en", "ru", "de").</summary>
    public static string CurrentLanguage { get; private set; } = "en";

    /// <summary>Available language codes.</summary>
    public static string[] AvailableLanguages { get; } = { "en", "ru", "de" };

    /// <summary>Human-readable names for each language code.</summary>
    public static string DisplayName(string code) => code switch
    {
        "en" => "English",
        "ru" => "Русский",
        "de" => "Deutsch",
        _ => code,
    };

    /// <summary>
    /// Switch the active localization to <paramref name="langCode"/>. This
    /// replaces the localization ResourceDictionary in Application.Resources
    /// so all DynamicResource bindings update immediately.
    /// </summary>
    public static void SwitchLanguage(string langCode)
    {
        if (string.IsNullOrWhiteSpace(langCode))
            langCode = "en";

        var uri = new Uri($"{DictionaryPrefix}{langCode}{DictionarySuffix}", UriKind.Relative);
        ResourceDictionary newDict;
        try
        {
            newDict = new ResourceDictionary { Source = uri };
        }
        catch
        {
            // Fallback to English if the requested dictionary doesn't exist.
            if (langCode != "en")
            {
                SwitchLanguage("en");
                return;
            }
            throw;
        }

        var app = Application.Current;
        if (app == null) return;

        // Remove the old localization dictionary (identified by Source path prefix).
        ResourceDictionary? existing = null;
        foreach (var dict in app.Resources.MergedDictionaries)
        {
            if (dict.Source != null && dict.Source.OriginalString.StartsWith(DictionaryPrefix))
            {
                existing = dict;
                break;
            }
        }
        if (existing != null)
        {
            app.Resources.MergedDictionaries.Remove(existing);
        }

        app.Resources.MergedDictionaries.Add(newDict);
        CurrentLanguage = langCode;
    }

    /// <summary>
    /// Get a localized string by key. Returns the key itself if not found.
    /// </summary>
    public static string Get(string key)
    {
        var app = Application.Current;
        if (app == null) return key;
        var val = app.TryFindResource(key);
        return val as string ?? key;
    }
}
