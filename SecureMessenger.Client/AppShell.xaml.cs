using Microsoft.Extensions.DependencyInjection;
using SecureMessenger.Client.Services;
using SecureMessenger.Client.ViewModels;

namespace SecureMessenger.Client;

public partial class AppShell : Shell
{
	public AppShell()
	{
		InitializeComponent();
		Loaded += OnShellLoaded;
	}

	/// <summary>
	/// При стартиране решаваме кой екран да покажем:
	///  • валиден (неизтекъл) JWT  → директно в чата ("запомни ме" за 24ч)
	///  • има профил, но няма токен → екран за вход
	///  • няма профил              → регистрация
	/// </summary>
	private async void OnShellLoaded(object? sender, EventArgs e)
	{
		Loaded -= OnShellLoaded;

		var keyStorage = Handler?.MauiContext?.Services?.GetService<KeyStorageService>();
		if (keyStorage is null)
			return;

		if (await keyStorage.HasValidTokenAsync())
		{
			await GoToAsync("//chat");
		}
		else if (await keyStorage.HasRegisteredUserAsync())
		{
			// Има ключове, но токенът е изтекъл/липсва. "Запомни ме": стартираме
			// входа автоматично, така че потребителят само минава пак през 2FA —
			// освен ако не е излязъл изрично (тогава го оставяме сам да влезе).
			if (!keyStorage.IsAutoLoginSuppressed())
				LoginViewModel.AutoLoginAfterRegister = true;

			await GoToAsync("//login");
		}
		else
		{
			await GoToAsync("//registration");
		}
	}
}
