using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;

namespace SecureMessenger.Server.Services;

/// <summary>
/// Реално изпращане на 2FA кодове по имейл през SMTP (MailKit).
///
/// Настройките идват от секцията "Smtp" в appsettings.json. За Gmail:
///   Host = smtp.gmail.com, Port = 587, UseStartTls = true,
///   User/FromEmail = вашия Gmail, Password = 16-символен App Password.
/// </summary>
public sealed class SmtpEmailSender : IEmailSender
{
    private readonly SmtpOptions _options;
    private readonly ILogger<SmtpEmailSender> _logger;

    public SmtpEmailSender(IOptions<SmtpOptions> options, ILogger<SmtpEmailSender> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    public async Task SendOtpAsync(string toEmail, string code, CancellationToken ct = default)
    {
        var message = new MimeMessage();
        message.From.Add(new MailboxAddress(_options.FromName, _options.FromEmail));
        message.To.Add(MailboxAddress.Parse(toEmail));
        message.Subject = "Вашият код за вход в Nightkey";

        var bodyText =
            $"Здравейте,\n\n" +
            $"Кодът ви за вход в Nightkey е: {code}\n\n" +
            $"Кодът е валиден 10 минути. Ако не сте опитвали да влезете, " +
            $"игнорирайте този имейл.\n\n— Nightkey";

        const string logoCid = "nightkeylogo";
        var bodyHtml =
            $"<div style=\"font-family:Arial,sans-serif;max-width:420px;margin:auto;text-align:center\">" +
            $"<img src=\"cid:{logoCid}\" alt=\"Nightkey\" width=\"56\" height=\"56\" style=\"display:block;margin:0 auto 8px\">" +
            $"<h2 style=\"color:#FF6B35;margin:0 0 12px;letter-spacing:.12em\">NIGHTKEY</h2>" +
            $"<p style=\"color:#333;margin:0 0 8px\">Кодът ви за вход е:</p>" +
            $"<div style=\"font-size:30px;font-weight:700;letter-spacing:.25em;" +
            $"background:#f4f4f4;border-radius:10px;padding:14px;color:#111\">{code}</div>" +
            $"<p style=\"color:#777;font-size:13px;margin-top:14px\">Валиден 10 минути. " +
            $"Ако не сте опитвали да влезете, игнорирайте този имейл.</p></div>";

        var builder = new BodyBuilder
        {
            TextBody = bodyText,
            HtmlBody = bodyHtml
        };

        // Вграждаме логото на Nightkey като CID ресурс — Gmail/Outlook го показват
        // inline, без да изискват „покажи изображения".
        try
        {
            var logoBytes = Convert.FromBase64String(NightkeyAssets.LogoPngBase64);
            var logo = builder.LinkedResources.Add("nightkey_logo.png", logoBytes);
            logo.ContentId = logoCid;
        }
        catch
        {
            // ако логото не може да се вгради, имейлът пак тръгва (само без иконата)
        }

        message.Body = builder.ToMessageBody();

        using var client = new SmtpClient();
        try
        {
            var socketOption = _options.UseStartTls
                ? SecureSocketOptions.StartTls
                : SecureSocketOptions.SslOnConnect;

            await client.ConnectAsync(_options.Host, _options.Port, socketOption, ct);
            await client.AuthenticateAsync(_options.User, _options.Password, ct);
            await client.SendAsync(message, ct);
            await client.DisconnectAsync(true, ct);

            _logger.LogInformation("2FA OTP email sent to {Email}", toEmail);
        }
        catch (Exception ex)
        {
            // Логваме без кода. Хвърляме нагоре, за да върне endpoint-ът грешка
            // и потребителят да опита пак / друг метод.
            _logger.LogError(ex, "Неуспешно изпращане на 2FA имейл до {Email}", toEmail);
            throw;
        }
    }
}
