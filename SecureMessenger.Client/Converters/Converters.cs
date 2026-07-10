using System.Globalization;

namespace SecureMessenger.Client.Converters;

public class InvertedBoolConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is bool b ? !b : true;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is bool b ? !b : false;
}

public class ErrorColorConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is bool isError && isError)
            return Color.FromArgb("#EF4444"); // NightError
        return Color.FromArgb("#22C55E"); // NightSuccess (green for success messages)
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>
/// IsOutgoing → background color.
/// Изходящи съобщения — оранжев акцент (Nightkey brand).
/// Входящи съобщения — неутрален тъмен фон.
/// </summary>
public class MessageBackgroundConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var isOutgoing = value is bool b && b;
        var isLight = Application.Current?.UserAppTheme == AppTheme.Light;
        var res = Application.Current?.Resources;

        if (isOutgoing)
        {
            // Изходящ балон = блед оттенък на акцента на текущата тема.
            var accent = ResColor(res, "NightkeyOrange", "#FF6B35");
            var mix = isLight ? Colors.White : Color.FromArgb("#1E1E1E");
            return Blend(accent, mix, isLight ? 0.84 : 0.80);
        }

        // Входящ балон = леко издигната повърхност на темата.
        return ResColor(res, "NightSurfaceElevated", isLight ? "#E4E6EB" : "#2A2A2A");
    }

    private static Color ResColor(ResourceDictionary? res, string key, string fallback)
        => res is not null && res.TryGetValue(key, out var v) && v is Color c ? c : Color.FromArgb(fallback);

    private static Color Blend(Color a, Color b, double t)
        => new Color(
            (float)(a.Red * (1 - t) + b.Red * t),
            (float)(a.Green * (1 - t) + b.Green * t),
            (float)(a.Blue * (1 - t) + b.Blue * t));

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>
/// IsOutgoing → LayoutOptions (изходящи се alignват вдясно, входящи вляво).
/// </summary>
public class MessageAlignmentConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var isOutgoing = value is bool b && b;
        return isOutgoing ? LayoutOptions.End : LayoutOptions.Start;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>
/// Преобразува DateTimeOffset в human-readable relative string.
/// "преди 5 секунди", "преди 2 минути", "вчера в 14:30", "16.04 14:30"
/// </summary>
public class RelativeTimeConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not DateTimeOffset timestamp)
            return "";

        var now = DateTimeOffset.UtcNow;
        var diff = now - timestamp;

        if (diff.TotalSeconds < 60)
            return $"преди {Math.Max(1, (int)diff.TotalSeconds)} сек";

        if (diff.TotalMinutes < 60)
            return $"преди {(int)diff.TotalMinutes} мин";

        if (diff.TotalHours < 24 && timestamp.LocalDateTime.Date == now.LocalDateTime.Date)
            return $"днес в {timestamp.LocalDateTime:HH:mm}";

        if (timestamp.LocalDateTime.Date == now.LocalDateTime.AddDays(-1).Date)
            return $"вчера в {timestamp.LocalDateTime:HH:mm}";

        return timestamp.LocalDateTime.ToString("dd.MM HH:mm");
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotImplementedException();
}