namespace SecureMessenger.Server.Services;

/// <summary>
/// Development implementation на <see cref="IEmailSender"/>.
///
/// Не праща истински имейл — вместо това записва OTP кода в server log-а.
/// Така целият 2FA поток е напълно работещ и тестваем локално, без да е нужен
/// SMTP сървър или истински пощенски акаунт.
///
/// За production: имплементирайте SMTP / SendGrid / Amazon SES вариант на
/// IEmailSender и го регистрирайте в Program.cs.
/// </summary>
public sealed class LoggingEmailSender : IEmailSender
{
    private readonly ILogger<LoggingEmailSender> _logger;

    public LoggingEmailSender(ILogger<LoggingEmailSender> logger)
    {
        _logger = logger;
    }

    public Task SendOtpAsync(string toEmail, string code, CancellationToken ct = default)
    {
        // ВНИМАНИЕ: кодът се логва само защото това е dev stub.
        // Истински sender НЕ трябва да логва кода.
        _logger.LogInformation(
            "[2FA EMAIL STUB] Кодът за вход {Code} е \"изпратен\" на {Email}. " +
            "(Сменете LoggingEmailSender с истински IEmailSender за production.)",
            code, toEmail);

        return Task.CompletedTask;
    }
}
