using SecureMessenger.Client;

namespace SecureMessenger.Client.Services;

/// <summary>Описание на една тема за избор от потребителя.</summary>
public sealed record AppThemeInfo(string Key, string Name, bool IsLight, string AccentHex);

/// <summary>
/// Многотемен двигател. Всяка тема е набор от цветови ресурси (Night* ключове),
/// който се добавя в MergedDictionaries и презаписва базовите стойности.
/// Темата се помни между стартиранията; по подразбиране е светла (за по-добра
/// четимост на проектор и при ежедневна употреба).
/// </summary>
public static class ThemeService
{
    private const string PrefKey = "app_theme";
    public const string DefaultKey = "light";

    public static readonly AppThemeInfo[] Themes =
    {
        new("light",  "Дневна (светла)",   true,  "#FF6B35"),
        new("dark",   "Нощна (тъмна)",     false, "#FF6B35"),
        new("ocean",  "Светла синя",        true,  "#2F6FED"),
        new("violet", "Тъмна виолетова",    false, "#8B5CF6"),
    };

    private static ResourceDictionary? _current;

    public static string Current => Preferences.Get(PrefKey, DefaultKey);

    public static void Initialize()
    {
        // Еднократно при тази версия: налагаме светлата тема по подразбиране,
        // дори ако от по-ранно тестване е била запазена тъмната. След това
        // изборът на потребителя от Настройки се пази нормално.
        if (!Preferences.Get("theme_default_light_applied", false))
        {
            Preferences.Set(PrefKey, DefaultKey);
            Preferences.Set("theme_default_light_applied", true);
        }
        ApplyInternal(Current);
    }

    public static void Set(string key)
    {
        if (Themes.All(t => t.Key != key)) key = DefaultKey;
        Preferences.Set(PrefKey, key);
        ApplyInternal(key);

        var window = Application.Current?.Windows?.FirstOrDefault();
        if (window is not null)
            window.Page = new AppShell();
    }

    private static void ApplyInternal(string key)
    {
        var app = Application.Current;
        if (app is null) return;

        if (_current is not null && app.Resources.MergedDictionaries.Contains(_current))
            app.Resources.MergedDictionaries.Remove(_current);

        var (dict, isLight) = Build(key);
        _current = dict;
        app.Resources.MergedDictionaries.Add(dict);
        app.UserAppTheme = isLight ? AppTheme.Light : AppTheme.Dark;
    }

    public static bool IsLight(string key)
        => Themes.FirstOrDefault(t => t.Key == key)?.IsLight ?? true;

    private static (ResourceDictionary dict, bool isLight) Build(string key)
    {
        // Базови повърхности
        var lightSurfaces = new Dictionary<string, string>
        {
            ["NightBlack"] = "#F4F5F7",
            ["NightOffBlack"] = "#FFFFFF",
            ["NightSurface"] = "#EEF0F3",
            ["NightSurfaceElevated"] = "#E4E6EB",
            ["NightBorder"] = "#DCDEE3",
            ["NightTextPrimary"] = "#1B1B1F",
            ["NightTextSecondary"] = "#4A4D52",
            ["NightTextMuted"] = "#8A8D93",
            ["NightSuccess"] = "#16A34A",
            ["NightError"] = "#DC2626",
            ["NightWarning"] = "#C2410C",
            ["NightBrandBg"] = "#E8EAEF",
        };
        var darkSurfaces = new Dictionary<string, string>
        {
            ["NightBlack"] = "#0A0A0A",
            ["NightOffBlack"] = "#141414",
            ["NightSurface"] = "#1E1E1E",
            ["NightSurfaceElevated"] = "#2A2A2A",
            ["NightBorder"] = "#333333",
            ["NightTextPrimary"] = "#FFFFFF",
            ["NightTextSecondary"] = "#B8B8B8",
            ["NightTextMuted"] = "#7A7A7A",
            ["NightSuccess"] = "#22C55E",
            ["NightError"] = "#EF4444",
            ["NightWarning"] = "#F59E0B",
            ["NightBrandBg"] = "#0A0A0A",
        };

        // Акценти по тема
        var (isLight, surfaces, accent) = key switch
        {
            "dark" => (false, darkSurfaces, new Dictionary<string, string>
            {
                ["NightkeyOrange"] = "#FF6B35", ["NightkeyOrangeHover"] = "#FF8855", ["NightkeyOrangePressed"] = "#E55520",
                ["NightAccentSoftBg"] = "#241509", ["NightAccentSoftBorder"] = "#3A2210",
            }),
            "ocean" => (true, lightSurfaces, new Dictionary<string, string>
            {
                ["NightkeyOrange"] = "#2F6FED", ["NightkeyOrangeHover"] = "#2A62D4", ["NightkeyOrangePressed"] = "#234FAD",
                ["NightAccentSoftBg"] = "#E6EEFD", ["NightAccentSoftBorder"] = "#C9DBFB",
            }),
            "violet" => (false, darkSurfaces, new Dictionary<string, string>
            {
                ["NightkeyOrange"] = "#8B5CF6", ["NightkeyOrangeHover"] = "#9D74F8", ["NightkeyOrangePressed"] = "#7C45E0",
                ["NightAccentSoftBg"] = "#211733", ["NightAccentSoftBorder"] = "#3A2A55",
            }),
            _ /* light */ => (true, lightSurfaces, new Dictionary<string, string>
            {
                ["NightkeyOrange"] = "#FF6B35", ["NightkeyOrangeHover"] = "#E85A28", ["NightkeyOrangePressed"] = "#CC4A1C",
                ["NightAccentSoftBg"] = "#FFE7DC", ["NightAccentSoftBorder"] = "#FFD2C2",
            }),
        };

        var rd = new ResourceDictionary();
        foreach (var kv in surfaces) rd[kv.Key] = Color.FromArgb(kv.Value);
        foreach (var kv in accent) rd[kv.Key] = Color.FromArgb(kv.Value);
        return (rd, isLight);
    }
}
