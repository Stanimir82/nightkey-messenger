using Microsoft.Extensions.Logging;
using SecureMessenger.Client.Pages;
using SecureMessenger.Client.Services;
using SecureMessenger.Client.ViewModels;
using CommunityToolkit.Maui;
namespace SecureMessenger.Client;

public static class MauiProgram
{
    public static MauiApp CreateMauiApp()
    {
        var builder = MauiApp.CreateBuilder();
        builder
            .UseMauiApp<App>()
            .UseMauiCommunityToolkit()
            .ConfigureFonts(fonts =>
            {
                fonts.AddFont("OpenSans-Regular.ttf", "OpenSansRegular");
                fonts.AddFont("OpenSans-Semibold.ttf", "OpenSansSemibold");
            });

        // === HTTP client за свързване със сървъра ===
        // За момента сървърът е на http://localhost:5182.
        // Адресът ще го направим конфигурируем по-късно.
        builder.Services.AddHttpClient<ApiClient>(client =>
        {
            client.BaseAddress = new Uri("http://192.168.0.100:5182");

            client.Timeout = TimeSpan.FromSeconds(30);
        });

        // === Application services ===
        builder.Services.AddSingleton<KeyStorageService>();
        builder.Services.AddSingleton<ChatService>();
        builder.Services.AddSingleton<BiometricService>();
        builder.Services.AddSingleton<ChatHistoryService>();

        // === ViewModels ===
        builder.Services.AddTransient<RegistrationViewModel>();
        builder.Services.AddTransient<LoginViewModel>();
        builder.Services.AddTransient<ChatViewModel>();

        // === Pages ===
        builder.Services.AddTransient<RegistrationPage>();
        builder.Services.AddTransient<LoginPage>();
        builder.Services.AddTransient<ChatPage>();
        builder.Services.AddTransient<AboutPage>();
        builder.Services.AddTransient<SettingsPage>();

#if DEBUG
        builder.Logging.AddDebug();
#endif

        return builder.Build();
    }
}