namespace SecureMessenger.Server.Services;

/// <summary>
/// Настройки за SMTP изпращане на имейли (2FA кодове).
/// Чете се от секцията "Smtp" в appsettings.json.
/// </summary>
public sealed class SmtpOptions
{
    public const string SectionName = "Smtp";

    /// <summary>SMTP хост, напр. smtp.gmail.com.</summary>
    public string Host { get; set; } = "";

    /// <summary>SMTP порт. 587 за STARTTLS (Gmail), 465 за implicit SSL.</summary>
    public int Port { get; set; } = 587;

    /// <summary>Потребител за SMTP автентикация (обикновено пълният имейл).</summary>
    public string User { get; set; } = "";

    /// <summary>
    /// Парола за SMTP. За Gmail това е 16-символен App Password
    /// (НЕ обикновената парола на акаунта).
    /// </summary>
    public string Password { get; set; } = "";

    /// <summary>Показвано име на подателя.</summary>
    public string FromName { get; set; } = "Nightkey";

    /// <summary>Имейл на подателя (за Gmail = User).</summary>
    public string FromEmail { get; set; } = "";

    /// <summary>true → STARTTLS (порт 587). false → implicit SSL (порт 465).</summary>
    public bool UseStartTls { get; set; } = true;

    /// <summary>
    /// Конфигуриран ли е SMTP достатъчно, че да опитаме реално изпращане?
    /// Ако не → приложението ползва LoggingEmailSender (кодът отива в server log-а).
    /// </summary>
    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(Host) &&
        !string.IsNullOrWhiteSpace(User) &&
        !string.IsNullOrWhiteSpace(Password) &&
        !string.IsNullOrWhiteSpace(FromEmail);
}
