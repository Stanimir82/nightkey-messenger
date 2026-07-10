using Microsoft.Extensions.DependencyInjection;
using SecureMessenger.Client.Services;

namespace SecureMessenger.Client;

public partial class App : Application
{
    public App()
    {
        InitializeComponent();

        // Прилага запазената тема (тъмна по подразбиране, или светла ако е избрана).
        ThemeService.Initialize();
    }

    protected override Window CreateWindow(IActivationState? activationState)
    {
        var window = new Window(new AppShell())
        {
            Title = "Nightkey"
        };
        return window;
    }
}