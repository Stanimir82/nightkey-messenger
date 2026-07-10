using SecureMessenger.Client.Services;
using SecureMessenger.Client.ViewModels;

namespace SecureMessenger.Client.Pages;

public partial class LoginPage : ContentPage
{
    private readonly LoginViewModel _vm;
    private readonly KeyStorageService _keyStorage;
    private readonly ChatHistoryService _history;

    public LoginPage(LoginViewModel vm, KeyStorageService keyStorage, ChatHistoryService history)
    {
        InitializeComponent();
        BindingContext = vm;
        _vm = vm;
        _keyStorage = keyStorage;
        _history = history;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        await _vm.LoadAsync();

        // Идваме направо от регистрация → стартираме входа автоматично (→ 2FA).
        if (LoginViewModel.AutoLoginAfterRegister)
        {
            LoginViewModel.AutoLoginAfterRegister = false;
            if (_vm.HasProfile)
                await _vm.LoginCommand.ExecuteAsync(null);
        }
    }

    private async void OnGoToRegistrationClicked(object? sender, EventArgs e)
    {
        await Shell.Current.GoToAsync("//registration");
    }

    private async void OnGoToChatClicked(object? sender, EventArgs e)
    {
        await Shell.Current.GoToAsync("//chat");
    }

    private async void OnGoToSettingsClicked(object? sender, EventArgs e)
    {
        await Shell.Current.GoToAsync("//settings");
    }

    private async void OnClearProfileClicked(object? sender, EventArgs e)
    {
        var confirm = await DisplayAlert(
            "Изтрий профил",
            "Това ще изтрие всички ключове от това устройство. Сигурни ли сте?",
            "Да, изтрий", "Отмени");

        if (!confirm) return;

        _keyStorage.ClearAll();
        await _history.ClearAsync(); // изтриваме и локалната история на разговорите
        await DisplayAlert("Готово", "Профилът е изтрит. Регистрирай се отново.", "OK");
        await Shell.Current.GoToAsync("//registration");
    }
}