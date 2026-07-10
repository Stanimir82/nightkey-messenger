namespace SecureMessenger.Server.Services;

/// <summary>
/// Абстракция за изпращане на имейли.
///
/// 2FA логиката зависи само от този интерфейс, а не от конкретен доставчик.
/// В момента има едно implementation — <see cref="LoggingEmailSender"/> — което
/// "праща" кода като го записва в server log-а (удобно за разработка/тестване).
///
/// За реално изпращане направете нов клас (напр. SmtpEmailSender), който
/// имплементира този интерфейс, и го регистрирайте в Program.cs вместо
/// LoggingEmailSender. Останалият код не се променя.
/// </summary>
public interface IEmailSender
{
    Task SendOtpAsync(string toEmail, string code, CancellationToken ct = default);
}
