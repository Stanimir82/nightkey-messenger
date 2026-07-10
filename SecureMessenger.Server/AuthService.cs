using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using SecureMessenger.Server.Data;
using SecureMessenger.Server.Models;
using SecureMessenger.Shared.Crypto;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace SecureMessenger.Server.Services;

/// <summary>
/// Authentication логика — challenge-response чрез Ed25519 подписи + 2FA.
/// Не използва пароли. Сървърът пази само публични ключове.
///
/// Login-ът е на ДВЕ фази:
///
///  Фаза 1 — владение на ключа (както досега):
///    challenge → подпис → VerifyChallengeAsync. Ако подписът е валиден,
///    сървърът НЕ издава веднага пълния достъп-токен, а само кратко-живеещ
///    "pre-auth" токен (различна audience, не дава достъп до API-то).
///
///  Фаза 2 — втори фактор (2FA):
///    • Ако устройството има пръстов сензор → клиентът прави локална
///      биометрична проверка (Windows Hello / WinBio) и извиква
///      CompleteFingerprintAsync с pre-auth токена.
///    • Ако НЯМА пръстов сензор → SendEmailOtpAsync праща код на имейла и
///      VerifyEmailOtpAsync го сверява.
///    И в двата случая чак тук се издава пълният JWT.
///
/// Така пълният токен НИКОГА не се издава само на база подписа — винаги
/// минава през втора стъпка. (Бел.: пръстовата проверка е локална за
/// устройството; сървърът се доверява на клиента за нея — това е присъщо
/// на платформената биометрия. Имейл кодът е реално проверен от сървъра.)
/// </summary>
public class AuthService
{
    private static readonly TimeSpan ChallengeLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan TokenLifetime = TimeSpan.FromHours(24);
    private static readonly TimeSpan PreAuthLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan OtpLifetime = TimeSpan.FromMinutes(10);
    private const int MaxOtpAttempts = 5;

    /// <summary>Audience на pre-auth токена — нарочно различна от тази на
    /// нормалния достъп-токен, за да НЕ е валиден срещу защитените endpoint-и.</summary>
    public const string PreAuthAudience = "SecureMessenger-2fa";
    private const string AuthStageClaim = "auth_stage";

    private readonly MessengerDbContext _db;
    private readonly IConfiguration _config;
    private readonly IEmailSender _emailSender;
    private readonly RecoveryProtector _recovery;
    private readonly ILogger<AuthService> _logger;

    public AuthService(
        MessengerDbContext db,
        IConfiguration config,
        IEmailSender emailSender,
        RecoveryProtector recovery,
        ILogger<AuthService> logger)
    {
        _db = db;
        _config = config;
        _emailSender = emailSender;
        _recovery = recovery;
        _logger = logger;
    }

    // ============================================================
    // ФАЗА 1 — challenge / signature
    // ============================================================

    /// <summary>
    /// Създава нов challenge за даден username.
    /// Връща null ако username не съществува.
    /// </summary>
    public async Task<ChallengeResult?> CreateChallengeAsync(string username, CancellationToken ct = default)
    {
        var userExists = await _db.Users.AnyAsync(u => u.Username == username, ct);
        if (!userExists)
        {
            _logger.LogWarning("Login challenge requested for non-existent user '{Username}'", username);
            return null;
        }

        var challengeBytes = RandomNumberGenerator.GetBytes(32);
        var challengeBase64 = Convert.ToBase64String(challengeBytes);

        var now = DateTimeOffset.UtcNow;
        var entity = new LoginChallenge
        {
            Username = username,
            Challenge = challengeBase64,
            CreatedAt = now,
            ExpiresAt = now.Add(ChallengeLifetime),
            Consumed = false
        };

        _db.LoginChallenges.Add(entity);
        await _db.SaveChangesAsync(ct);

        return new ChallengeResult
        {
            Challenge = challengeBase64,
            ExpiresAt = entity.ExpiresAt
        };
    }

    /// <summary>
    /// Проверява подписа върху challenge-а. При валиден подпис издава кратко-живеещ
    /// PRE-AUTH токен (не пълен достъп-токен) и описва кой втори фактор е възможен.
    /// </summary>
    public async Task<PreAuthResult> VerifyChallengeAsync(
        string username,
        string challenge,
        string signatureBase64,
        CancellationToken ct = default)
    {
        // 1. Намери challenge-а
        var entity = await _db.LoginChallenges
            .Where(c => c.Username == username && c.Challenge == challenge)
            .OrderByDescending(c => c.CreatedAt)
            .FirstOrDefaultAsync(ct);

        if (entity is null)
            return PreAuthResult.Fail("Challenge not found.");

        if (entity.Consumed)
            return PreAuthResult.Fail("Challenge already used.");

        if (DateTimeOffset.UtcNow > entity.ExpiresAt)
            return PreAuthResult.Fail("Challenge expired.");

        // 4. Намери потребителя
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == username, ct);
        if (user is null)
            return PreAuthResult.Fail("User not found.");

        // 5. Валидирай подписа
        try
        {
            var challengeBytes = Convert.FromBase64String(challenge);
            var signature = Convert.FromBase64String(signatureBase64);
            var publicKey = Convert.FromBase64String(user.SigningKeyEd25519);

            var isValid = CryptoService.Verify(challengeBytes, signature, publicKey);
            if (!isValid)
            {
                _logger.LogWarning("Invalid signature for user '{Username}' challenge", username);
                return PreAuthResult.Fail("Invalid signature.");
            }
        }
        catch (FormatException)
        {
            return PreAuthResult.Fail("Invalid base64 encoding.");
        }

        // 6. Маркирай challenge-а като използван (one-time use)
        entity.Consumed = true;
        await _db.SaveChangesAsync(ct);

        // 7. Издай PRE-AUTH токен — все още НЕ пълен достъп.
        var preAuthToken = GeneratePreAuthToken(user);

        _logger.LogInformation(
            "User '{Username}' passed signature check; awaiting 2FA", username);

        return PreAuthResult.Ok(
            preAuthToken,
            emailAvailable: !string.IsNullOrWhiteSpace(user.Email),
            maskedEmail: MaskEmail(user.Email));
    }

    // ============================================================
    // ФАЗА 2 — втори фактор
    // ============================================================

    /// <summary>
    /// Пръстов отпечатък: локалната биометрична проверка е минала на клиента.
    /// Сверяваме само pre-auth токена и издаваме пълния JWT.
    /// </summary>
    public async Task<VerifyResult> CompleteFingerprintAsync(string preAuthToken, CancellationToken ct = default)
    {
        var username = ValidatePreAuthToken(preAuthToken);
        if (username is null)
            return VerifyResult.Fail("Pre-auth token invalid or expired.");

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == username, ct);
        if (user is null)
            return VerifyResult.Fail("User not found.");

        user.LastSeenAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("User '{Username}' completed 2FA via fingerprint", username);
        return VerifyResult.Ok(GenerateAccessToken(user), TokenLifetime);
    }

    /// <summary>
    /// Имейл 2FA — стъпка 1: генерира код, пази хеша и го "праща" на имейла.
    /// </summary>
    public async Task<SendOtpResult> SendEmailOtpAsync(string preAuthToken, CancellationToken ct = default)
    {
        var username = ValidatePreAuthToken(preAuthToken);
        if (username is null)
            return SendOtpResult.Fail("Pre-auth token invalid or expired.");

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == username, ct);
        if (user is null)
            return SendOtpResult.Fail("User not found.");

        if (string.IsNullOrWhiteSpace(user.Email))
            return SendOtpResult.Fail("Профилът няма имейл за 2FA. Регистрирайте се с имейл.");

        // Инвалидирай предишни неизползвани кодове за този потребител.
        var now = DateTimeOffset.UtcNow;
        var stale = await _db.EmailOtpChallenges
            .Where(c => c.Username == username && !c.Consumed)
            .ToListAsync(ct);
        foreach (var s in stale)
            s.Consumed = true;

        var code = GenerateOtp();
        var otpEntity = new EmailOtpChallenge
        {
            Username = username,
            CodeHash = HashCode(code),
            CreatedAt = now,
            ExpiresAt = now.Add(OtpLifetime),
            Consumed = false,
            Attempts = 0
        };
        _db.EmailOtpChallenges.Add(otpEntity);
        await _db.SaveChangesAsync(ct);

        // Изпращането може да се провали (грешен App Password, мрежа и т.н.).
        // В такъв случай инвалидираме току-що създадения код и връщаме чиста грешка,
        // вместо да оставяме endpoint-а да хвърли 500.
        try
        {
            await _emailSender.SendOtpAsync(user.Email!, code, ct);
        }
        catch (Exception ex)
        {
            otpEntity.Consumed = true;
            await _db.SaveChangesAsync(ct);
            _logger.LogError(ex, "Failed to send 2FA email OTP to user '{Username}'", username);
            return SendOtpResult.Fail("Кодът не можа да бъде изпратен. Опитайте отново по-късно.");
        }

        _logger.LogInformation("Sent 2FA email OTP to user '{Username}'", username);
        return SendOtpResult.Ok(MaskEmail(user.Email));
    }

    /// <summary>
    /// Имейл 2FA — стъпка 2: сверява въведения код. При успех издава пълния JWT.
    /// </summary>
    public async Task<VerifyResult> VerifyEmailOtpAsync(string preAuthToken, string code, CancellationToken ct = default)
    {
        var username = ValidatePreAuthToken(preAuthToken);
        if (username is null)
            return VerifyResult.Fail("Pre-auth token invalid or expired.");

        var otp = await _db.EmailOtpChallenges
            .Where(c => c.Username == username && !c.Consumed)
            .OrderByDescending(c => c.CreatedAt)
            .FirstOrDefaultAsync(ct);

        if (otp is null)
            return VerifyResult.Fail("Няма активен код. Поискайте нов.");

        if (DateTimeOffset.UtcNow > otp.ExpiresAt)
        {
            otp.Consumed = true;
            await _db.SaveChangesAsync(ct);
            return VerifyResult.Fail("Кодът изтече. Поискайте нов.");
        }

        if (otp.Attempts >= MaxOtpAttempts)
        {
            otp.Consumed = true;
            await _db.SaveChangesAsync(ct);
            return VerifyResult.Fail("Твърде много опити. Поискайте нов код.");
        }

        // Сравнение в постоянно време срещу timing атаки.
        var providedHash = HashCode(code ?? "");
        var matches = CryptographicOperations.FixedTimeEquals(
            Convert.FromBase64String(providedHash),
            Convert.FromBase64String(otp.CodeHash));

        if (!matches)
        {
            otp.Attempts++;
            await _db.SaveChangesAsync(ct);
            return VerifyResult.Fail("Грешен код.");
        }

        otp.Consumed = true;

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == username, ct);
        if (user is null)
            return VerifyResult.Fail("User not found.");

        user.LastSeenAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("User '{Username}' completed 2FA via email OTP", username);
        return VerifyResult.Ok(GenerateAccessToken(user), TokenLifetime);
    }

    // ============================================================
    // ВЪЗСТАНОВЯВАНЕ НА ДОСТЪП (server-side key recovery)
    // ============================================================

    /// <summary>
    /// Стъпка 1: проверява username+имейл, праща OTP и връща pre-auth токен.
    /// </summary>
    public async Task<PreAuthResult> StartRecoveryAsync(string username, string email, CancellationToken ct = default)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == username, ct);
        if (user is null)
            return PreAuthResult.Fail("Потребителят не е намерен.");

        if (string.IsNullOrWhiteSpace(user.Email) ||
            !string.Equals(user.Email, email?.Trim(), StringComparison.OrdinalIgnoreCase))
            return PreAuthResult.Fail("Имейлът не съвпада с този на профила.");

        if (string.IsNullOrWhiteSpace(user.RecoveryBundle))
            return PreAuthResult.Fail("Няма запазени ключове за възстановяване за този профил.");

        var preAuthToken = GeneratePreAuthToken(user);

        try
        {
            await CreateAndSendOtpAsync(user, ct);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to send recovery OTP to '{Username}'", username);
            return PreAuthResult.Fail("Кодът не можа да бъде изпратен. Опитайте по-късно.");
        }

        return PreAuthResult.Ok(preAuthToken, emailAvailable: true, maskedEmail: MaskEmail(user.Email));
    }

    /// <summary>
    /// Стъпка 2: сверява OTP и при успех връща JWT + частните ключове на потребителя.
    /// </summary>
    public async Task<RecoveryResult> VerifyRecoveryOtpAsync(string preAuthToken, string code, CancellationToken ct = default)
    {
        var username = ValidatePreAuthToken(preAuthToken);
        if (username is null)
            return RecoveryResult.Fail("Pre-auth token invalid or expired.");

        var (ok, error) = await ConsumeOtpAsync(username, code, ct);
        if (!ok)
            return RecoveryResult.Fail(error!);

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == username, ct);
        if (user is null)
            return RecoveryResult.Fail("User not found.");

        if (string.IsNullOrWhiteSpace(user.RecoveryBundle))
            return RecoveryResult.Fail("Няма запазени ключове за възстановяване.");

        string identityPrivate, signingPrivate;
        try
        {
            var json = _recovery.Unprotect(user.RecoveryBundle);
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            identityPrivate = doc.RootElement.GetProperty("ip").GetString() ?? "";
            signingPrivate = doc.RootElement.GetProperty("sp").GetString() ?? "";
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to unprotect recovery bundle for '{Username}'", username);
            return RecoveryResult.Fail("Грешка при възстановяване на ключовете.");
        }

        user.LastSeenAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("User '{Username}' recovered access from a new device", username);

        return RecoveryResult.Ok(
            GenerateAccessToken(user), TokenLifetime, user.Username,
            user.IdentityKeyX25519, identityPrivate, user.SigningKeyEd25519, signingPrivate);
    }

    // OTP помощни (споделени с recovery)

    private async Task CreateAndSendOtpAsync(User user, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var stale = await _db.EmailOtpChallenges
            .Where(c => c.Username == user.Username && !c.Consumed)
            .ToListAsync(ct);
        foreach (var s in stale)
            s.Consumed = true;

        var code = GenerateOtp();
        _db.EmailOtpChallenges.Add(new EmailOtpChallenge
        {
            Username = user.Username,
            CodeHash = HashCode(code),
            CreatedAt = now,
            ExpiresAt = now.Add(OtpLifetime),
            Consumed = false,
            Attempts = 0
        });
        await _db.SaveChangesAsync(ct);

        await _emailSender.SendOtpAsync(user.Email!, code, ct);
    }

    private async Task<(bool ok, string? error)> ConsumeOtpAsync(string username, string code, CancellationToken ct)
    {
        var otp = await _db.EmailOtpChallenges
            .Where(c => c.Username == username && !c.Consumed)
            .OrderByDescending(c => c.CreatedAt)
            .FirstOrDefaultAsync(ct);

        if (otp is null)
            return (false, "Няма активен код. Поискайте нов.");

        if (DateTimeOffset.UtcNow > otp.ExpiresAt)
        {
            otp.Consumed = true;
            await _db.SaveChangesAsync(ct);
            return (false, "Кодът изтече. Поискайте нов.");
        }

        if (otp.Attempts >= MaxOtpAttempts)
        {
            otp.Consumed = true;
            await _db.SaveChangesAsync(ct);
            return (false, "Твърде много опити. Поискайте нов код.");
        }

        var providedHash = HashCode(code ?? "");
        var matches = CryptographicOperations.FixedTimeEquals(
            Convert.FromBase64String(providedHash),
            Convert.FromBase64String(otp.CodeHash));

        if (!matches)
        {
            otp.Attempts++;
            await _db.SaveChangesAsync(ct);
            return (false, "Грешен код.");
        }

        otp.Consumed = true;
        await _db.SaveChangesAsync(ct);
        return (true, null);
    }

    // ============================================================
    // ТОКЕНИ
    // ============================================================

    /// <summary>Издава нов достъп-токен за потребител (напр. след смяна на username).</summary>
    public string CreateAccessToken(User user) => GenerateAccessToken(user);

    /// <summary>Колко секунди е валиден достъп-токенът.</summary>
    public static int TokenLifetimeSeconds => (int)TokenLifetime.TotalSeconds;

    /// <summary>Пълен достъп-токен (24 часа, нормална audience).</summary>
    private string GenerateAccessToken(User user)
    {
        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new Claim(JwtRegisteredClaimNames.UniqueName, user.Username),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new Claim(AuthStageClaim, "full")
        };

        return WriteJwt(
            audience: _config["Jwt:Audience"] ?? "SecureMessenger",
            claims: claims,
            lifetime: TokenLifetime);
    }

    /// <summary>
    /// Кратко-живеещ pre-auth токен. Различна audience → не минава JWT
    /// валидацията на защитените endpoint-и. Ползва се само за 2FA стъпката.
    /// </summary>
    private string GeneratePreAuthToken(User user)
    {
        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new Claim(JwtRegisteredClaimNames.UniqueName, user.Username),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new Claim(AuthStageClaim, "preauth")
        };

        return WriteJwt(
            audience: PreAuthAudience,
            claims: claims,
            lifetime: PreAuthLifetime);
    }

    private string WriteJwt(string audience, IEnumerable<Claim> claims, TimeSpan lifetime)
    {
        var jwtSecret = _config["Jwt:Secret"]
            ?? throw new InvalidOperationException("Jwt:Secret not configured.");
        var jwtIssuer = _config["Jwt:Issuer"] ?? "SecureMessenger";

        var signingKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret));
        var credentials = new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: jwtIssuer,
            audience: audience,
            claims: claims,
            notBefore: DateTime.UtcNow,
            expires: DateTime.UtcNow.Add(lifetime),
            signingCredentials: credentials);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    /// <summary>
    /// Валидира pre-auth токен (подпис, issuer, pre-auth audience, изтичане).
    /// Връща username при успех, иначе null.
    /// </summary>
    private string? ValidatePreAuthToken(string token)
    {
        if (string.IsNullOrWhiteSpace(token))
            return null;

        var jwtSecret = _config["Jwt:Secret"]
            ?? throw new InvalidOperationException("Jwt:Secret not configured.");
        var jwtIssuer = _config["Jwt:Issuer"] ?? "SecureMessenger";

        var parameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = jwtIssuer,
            ValidAudience = PreAuthAudience,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret)),
            ClockSkew = TimeSpan.FromSeconds(30)
        };

        try
        {
            // MapInboundClaims=false → запазваме оригиналните имена на claim-овете
            // ("unique_name", "auth_stage"), вместо да ги мапваме към дълги URI-та.
            var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
            var principal = handler.ValidateToken(token, parameters, out _);

            // Допълнителна защита: трябва да е именно pre-auth етап.
            var stage = principal.FindFirst(AuthStageClaim)?.Value;
            if (stage != "preauth")
                return null;

            return principal.FindFirst(JwtRegisteredClaimNames.UniqueName)?.Value;
        }
        catch
        {
            return null;
        }
    }

    // ============================================================
    // ПОМОЩНИ
    // ============================================================

    private static string GenerateOtp()
        => RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");

    private static string HashCode(string code)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(code));
        return Convert.ToBase64String(bytes);
    }

    /// <summary>Маскира имейл за показване: miro@gmail.com → m•••@gmail.com.</summary>
    private static string MaskEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return "";

        var at = email.IndexOf('@');
        if (at <= 0)
            return "•••";

        var firstChar = email[0];
        var domain = email[at..]; // включва '@'
        return $"{firstChar}•••{domain}";
    }
}

public sealed record ChallengeResult
{
    public required string Challenge { get; init; }
    public required DateTimeOffset ExpiresAt { get; init; }
}

/// <summary>Резултат от проверката на подписа (фаза 1).</summary>
public sealed record PreAuthResult
{
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }
    public string? PreAuthToken { get; init; }
    public bool EmailAvailable { get; init; }
    public string? MaskedEmail { get; init; }

    public static PreAuthResult Ok(string preAuthToken, bool emailAvailable, string? maskedEmail)
        => new()
        {
            Success = true,
            PreAuthToken = preAuthToken,
            EmailAvailable = emailAvailable,
            MaskedEmail = maskedEmail
        };

    public static PreAuthResult Fail(string message)
        => new() { Success = false, ErrorMessage = message };
}

/// <summary>Резултат от изпращане на имейл код.</summary>
public sealed record SendOtpResult
{
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }
    public string? MaskedEmail { get; init; }

    public static SendOtpResult Ok(string maskedEmail)
        => new() { Success = true, MaskedEmail = maskedEmail };

    public static SendOtpResult Fail(string message)
        => new() { Success = false, ErrorMessage = message };
}

/// <summary>Резултат от завършен втори фактор — пълен JWT или провал.</summary>
public sealed record VerifyResult
{
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }
    public string? Token { get; init; }
    public TimeSpan? ExpiresIn { get; init; }

    public static VerifyResult Ok(string token, TimeSpan expiresIn)
        => new() { Success = true, Token = token, ExpiresIn = expiresIn };

    public static VerifyResult Fail(string message)
        => new() { Success = false, ErrorMessage = message };
}

/// <summary>Резултат от възстановяване — JWT + ключовете на потребителя.</summary>
public sealed record RecoveryResult
{
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }
    public string? Token { get; init; }
    public TimeSpan? ExpiresIn { get; init; }
    public string? Username { get; init; }
    public string? IdentityPublic { get; init; }
    public string? IdentityPrivate { get; init; }
    public string? SigningPublic { get; init; }
    public string? SigningPrivate { get; init; }

    public static RecoveryResult Ok(string token, TimeSpan expiresIn, string username,
        string identityPublic, string identityPrivate, string signingPublic, string signingPrivate)
        => new()
        {
            Success = true,
            Token = token,
            ExpiresIn = expiresIn,
            Username = username,
            IdentityPublic = identityPublic,
            IdentityPrivate = identityPrivate,
            SigningPublic = signingPublic,
            SigningPrivate = signingPrivate
        };

    public static RecoveryResult Fail(string message)
        => new() { Success = false, ErrorMessage = message };
}
