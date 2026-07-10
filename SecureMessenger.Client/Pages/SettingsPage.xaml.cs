using SecureMessenger.Client.Services;

namespace SecureMessenger.Client.Pages;

public partial class SettingsPage : ContentPage
{
    private readonly KeyStorageService _keyStorage;
    private readonly ApiClient _api;
    private readonly ChatService _chat;

    public SettingsPage(KeyStorageService keyStorage, ApiClient api, ChatService chat)
    {
        InitializeComponent();
        _keyStorage = keyStorage;
        _api = api;
        _chat = chat;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();

        UsernameEntry.Text = await _keyStorage.GetUsernameAsync() ?? "";
        EmailEntry.Text = await _keyStorage.GetEmailAsync() ?? "";

        BuildThemeButtons();
    }

    private void BuildThemeButtons()
    {
        ThemeList.Children.Clear();

        var current = ThemeService.Current;
        var elevated = (Color)Application.Current!.Resources["NightSurfaceElevated"];
        var text = (Color)Application.Current!.Resources["NightTextSecondary"];
        var night = (Color)Application.Current!.Resources["NightBlack"];

        foreach (var theme in ThemeService.Themes)
        {
            var active = theme.Key == current;
            var accent = Color.FromArgb(theme.AccentHex);

            var grid = new Grid { ColumnDefinitions = { new ColumnDefinition(GridLength.Auto), new ColumnDefinition(GridLength.Star) }, ColumnSpacing = 12, HeightRequest = 46 };

            // акцентна точка
            var dot = new Border
            {
                WidthRequest = 22, HeightRequest = 22, BackgroundColor = accent,
                StrokeThickness = 0, VerticalOptions = LayoutOptions.Center,
                StrokeShape = new Microsoft.Maui.Controls.Shapes.RoundRectangle { CornerRadius = 6 }
            };
            Grid.SetColumn(dot, 0); grid.Children.Add(dot);

            var label = new Label
            {
                Text = theme.Name + (active ? "  ✓" : ""),
                FontSize = 14.5, FontAttributes = active ? FontAttributes.Bold : FontAttributes.None,
                TextColor = active ? (Color)Application.Current!.Resources["NightTextPrimary"] : text,
                VerticalOptions = LayoutOptions.Center
            };
            Grid.SetColumn(label, 1); grid.Children.Add(label);

            var btn = new Border
            {
                Padding = new Thickness(14, 4),
                BackgroundColor = active ? elevated : (Color)Application.Current!.Resources["NightOffBlack"],
                Stroke = active ? accent : (Color)Application.Current!.Resources["NightBorder"],
                StrokeThickness = active ? 1.5 : 1,
                StrokeShape = new Microsoft.Maui.Controls.Shapes.RoundRectangle { CornerRadius = 12 },
                Content = grid
            };
            var key = theme.Key;
            var tap = new TapGestureRecognizer();
            tap.Tapped += (_, _) => { if (ThemeService.Current != key) ThemeService.Set(key); };
            btn.GestureRecognizers.Add(tap);

            ThemeList.Children.Add(btn);
        }
    }

    private async void OnSaveEmail(object? sender, EventArgs e)
    {
        var email = (EmailEntry.Text ?? "").Trim();
        ProfileStatus.Text = "Запазване на имейл…";

        var result = await _api.UpdateEmailAsync(email);
        if (result.Success)
        {
            await _keyStorage.SaveEmailAsync(email);
            ProfileStatus.Text = "Имейлът е обновен.";
        }
        else
        {
            ProfileStatus.Text = $"Грешка: {result.ErrorMessage}";
        }
    }

    private async void OnSaveUsername(object? sender, EventArgs e)
    {
        var newName = (UsernameEntry.Text ?? "").Trim();
        var current = await _keyStorage.GetUsernameAsync() ?? "";

        if (string.Equals(newName, current, StringComparison.Ordinal))
        {
            ProfileStatus.Text = "Потребителското име е същото.";
            return;
        }

        ProfileStatus.Text = "Запазване на потребителско име…";

        var result = await _api.UpdateUsernameAsync(newName);
        if (!result.Success)
        {
            ProfileStatus.Text = $"Грешка: {result.ErrorMessage}";
            return;
        }

        // Обновяваме локалното състояние с новото име и новия токен.
        await _keyStorage.SaveUsernameAsync(result.Data!.Username);
        await _keyStorage.SaveTokenAsync(result.Data.Token);

        // Затваряме старата SignalR връзка → ще се отвори наново с новия токен.
        await _chat.ResetConnectionAsync();

        ProfileStatus.Text = "Потребителското име е обновено.";
    }

    private async void OnBackClicked(object? sender, EventArgs e)
    {
        if (await _keyStorage.HasValidTokenAsync())
            await Shell.Current.GoToAsync("//chat");
        else
            await Shell.Current.GoToAsync("//login");
    }
}
