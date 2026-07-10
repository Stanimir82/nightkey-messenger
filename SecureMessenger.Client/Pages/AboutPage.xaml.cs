using SecureMessenger.Client.Services;

namespace SecureMessenger.Client.Pages;

public partial class AboutPage : ContentPage
{
    private readonly KeyStorageService _keyStorage;

    public AboutPage(KeyStorageService keyStorage)
    {
        InitializeComponent();
        _keyStorage = keyStorage;
    }

    private async void OnBackClicked(object sender, EventArgs e)
    {
        // Връщаме се там, откъдето е логично: ако сме логнати (валиден токен) →
        // обратно в чата; иначе → към входа/регистрацията.
        if (await _keyStorage.HasValidTokenAsync())
            await Shell.Current.GoToAsync("//chat");
        else
            await Shell.Current.GoToAsync("//login");
    }
}
