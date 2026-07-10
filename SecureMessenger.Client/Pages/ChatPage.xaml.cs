using SecureMessenger.Client.ViewModels;

namespace SecureMessenger.Client.Pages;

public partial class ChatPage : ContentPage
{
    private readonly ChatViewModel _vm;

    public ChatPage(ChatViewModel vm)
    {
        InitializeComponent();
        BindingContext = vm;
        _vm = vm;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        await _vm.LoadAsync();
    }

    private async void OnGoToAboutClicked(object? sender, EventArgs e)
    {
        await Shell.Current.GoToAsync("//about");
    }

    private async void OnGoToSettingsClicked(object? sender, EventArgs e)
    {
        await Shell.Current.GoToAsync("//settings");
    }

    private async void OnLogoutClicked(object? sender, EventArgs e)
    {
        _vm.Logout();
        await Shell.Current.GoToAsync("//login");
    }
}