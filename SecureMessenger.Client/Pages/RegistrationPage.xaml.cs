using SecureMessenger.Client.ViewModels;

namespace SecureMessenger.Client.Pages;

public partial class RegistrationPage : ContentPage
{
    public RegistrationPage(RegistrationViewModel vm)
    {
        InitializeComponent();
        BindingContext = vm;
    }

    private async void OnGoToLoginClicked(object? sender, EventArgs e)
    {
        await Shell.Current.GoToAsync("//login");
    }

    private async void OnGoToAboutClicked(object? sender, EventArgs e)
    {
        await Shell.Current.GoToAsync("//about");
    }

    private async void OnGoToSettingsClicked(object? sender, EventArgs e)
    {
        await Shell.Current.GoToAsync("//settings");
    }
}