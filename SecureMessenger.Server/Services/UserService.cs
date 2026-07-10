using Microsoft.EntityFrameworkCore;
using SecureMessenger.Server.Data;
using SecureMessenger.Server.Models;
using SecureMessenger.Shared.Crypto;
using SecureMessenger.Shared.Dtos;
using System.Text;

namespace SecureMessenger.Server.Services;

/// <summary>
/// Бизнес логика свързана с потребителите — регистрация, четене на профил.
/// Не зависи от ASP.NET Core API слоя — лесно се тества.
/// </summary>
public class UserService
{
    private readonly MessengerDbContext _db;
    private readonly RecoveryProtector _recovery;
    private readonly ILogger<UserService> _logger;

    public UserService(MessengerDbContext db, RecoveryProtector recovery, ILogger<UserService> logger)
    {
        _db = db;
        _recovery = recovery;
        _logger = logger;
    }

    /// <summary>
    /// Регистрира нов потребител след валидация на ключовете и proof-of-possession.
    /// </summary>
    /// <returns>Резултат описващ дали е успешно или защо не.</returns>
    public async Task<RegisterResult> RegisterAsync(UserRegistration request, CancellationToken ct = default)
    {
        // 1. Базова валидация на входните данни
        if (string.IsNullOrWhiteSpace(request.Username) || request.Username.Length < 3 || request.Username.Length > 32)
            return RegisterResult.Fail("Username must be between 3 and 32 characters.");

        if (!IsValidBase64Key(request.IdentityKeyX25519, expectedRawBytes: 32))
            return RegisterResult.Fail("Invalid X25519 identity key format.");

        if (!IsValidBase64Key(request.SigningKeyEd25519, expectedRawBytes: 32))
            return RegisterResult.Fail("Invalid Ed25519 signing key format.");

        if (string.IsNullOrWhiteSpace(request.ProofOfPossession))
            return RegisterResult.Fail("Proof of possession is required.");

        // Имейлът е по избор на ниво DTO (за стари клиенти), но ако е подаден —
        // валидираме формата. Ползва се само за 2FA fallback по имейл.
        if (!string.IsNullOrWhiteSpace(request.Email))
        {
            if (request.Email.Length > 256 ||
                !new System.ComponentModel.DataAnnotations.EmailAddressAttribute().IsValid(request.Email))
            {
                return RegisterResult.Fail("Invalid email address.");
            }
        }

        // 2. Проверка че username не е зает
        var usernameTaken = await _db.Users
            .AnyAsync(u => u.Username == request.Username, ct);

        if (usernameTaken)
            return RegisterResult.Fail("Username is already taken.");

        // 3. Валидация на proof-of-possession
        // Клиентът трябва да е подписал своя username с Ed25519 частния ключ.
        // Това доказва, че владее съответния частен ключ — иначе всеки може
        // да регистрира чужди публични ключове.
        try
        {
            var usernameBytes = Encoding.UTF8.GetBytes(request.Username);
            var signature = Convert.FromBase64String(request.ProofOfPossession);
            var ed25519PublicKey = Convert.FromBase64String(request.SigningKeyEd25519);

            var isValid = CryptoService.Verify(usernameBytes, signature, ed25519PublicKey);
            if (!isValid)
            {
                _logger.LogWarning("Proof-of-possession failed for username '{Username}'", request.Username);
                return RegisterResult.Fail("Invalid proof of possession.");
            }
        }
        catch (FormatException)
        {
            return RegisterResult.Fail("Proof of possession is not valid base64.");
        }

        // 4. Записване в базата
        // Ако клиентът е подал частните ключове за възстановяване — пазим ги шифровани.
        string? recoveryBundle = null;
        if (!string.IsNullOrWhiteSpace(request.IdentityPrivateKeyX25519) &&
            !string.IsNullOrWhiteSpace(request.SigningPrivateKeyEd25519))
        {
            var bundleJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                ip = request.IdentityPrivateKeyX25519,
                sp = request.SigningPrivateKeyEd25519
            });
            recoveryBundle = _recovery.Protect(bundleJson);
        }

        var user = new User
        {
            Username = request.Username,
            IdentityKeyX25519 = request.IdentityKeyX25519,
            SigningKeyEd25519 = request.SigningKeyEd25519,
            Email = string.IsNullOrWhiteSpace(request.Email) ? null : request.Email.Trim(),
            RecoveryBundle = recoveryBundle,
            RegisteredAt = DateTimeOffset.UtcNow
        };

        _db.Users.Add(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Registered new user '{Username}' with ID {UserId}", user.Username, user.Id);

        return RegisterResult.Ok(user.Id, user.Username, user.RegisteredAt);
    }

    /// <summary>Сменя имейла на потребителя (от Настройки).</summary>
    public async Task<UpdateResult> UpdateEmailAsync(string username, string newEmail, CancellationToken ct = default)
    {
        newEmail = (newEmail ?? "").Trim();
        if (string.IsNullOrWhiteSpace(newEmail) || newEmail.Length > 256 ||
            !new System.ComponentModel.DataAnnotations.EmailAddressAttribute().IsValid(newEmail))
            return UpdateResult.Fail("Невалиден имейл адрес.");

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == username, ct);
        if (user is null)
            return UpdateResult.Fail("Потребителят не е намерен.");

        user.Email = newEmail;
        await _db.SaveChangesAsync(ct);
        _logger.LogInformation("User '{Username}' changed email", username);
        return UpdateResult.Ok();
    }

    /// <summary>
    /// Сменя потребителското име. Обновява и препратките в съобщения/прикачени файлове,
    /// за да остане историята консистентна. Ключовете не се променят.
    /// </summary>
    public async Task<UpdateResult> UpdateUsernameAsync(string currentUsername, string newUsername, CancellationToken ct = default)
    {
        newUsername = (newUsername ?? "").Trim();
        if (newUsername.Length < 3 || newUsername.Length > 32)
            return UpdateResult.Fail("Username трябва да е между 3 и 32 символа.");

        if (string.Equals(newUsername, currentUsername, StringComparison.Ordinal))
            return UpdateResult.Ok(); // няма промяна

        var taken = await _db.Users.AnyAsync(u => u.Username == newUsername, ct);
        if (taken)
            return UpdateResult.Fail("Username вече е зает.");

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == currentUsername, ct);
        if (user is null)
            return UpdateResult.Fail("Потребителят не е намерен.");

        // Обновяваме препратките по старото име (DB-level update).
        await _db.Messages.Where(m => m.SenderUsername == currentUsername)
            .ExecuteUpdateAsync(s => s.SetProperty(m => m.SenderUsername, newUsername), ct);
        await _db.Messages.Where(m => m.RecipientUsername == currentUsername)
            .ExecuteUpdateAsync(s => s.SetProperty(m => m.RecipientUsername, newUsername), ct);
        await _db.AttachmentBlobs.Where(a => a.SenderUsername == currentUsername)
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.SenderUsername, newUsername), ct);
        await _db.AttachmentBlobs.Where(a => a.RecipientUsername == currentUsername)
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.RecipientUsername, newUsername), ct);

        user.Username = newUsername;
        await _db.SaveChangesAsync(ct);
        _logger.LogInformation("User '{Old}' renamed to '{New}'", currentUsername, newUsername);
        return UpdateResult.Ok();
    }

    /// <summary>
    /// Чете публичните ключове на потребител по username — за да може Alice
    /// да шифрова съобщение за Bob.
    /// </summary>
    public async Task<PublicKeyBundle?> GetPublicKeysAsync(string username, CancellationToken ct = default)
    {
        var user = await _db.Users
            .AsNoTracking()
            .FirstOrDefaultAsync(u => u.Username == username, ct);

        if (user is null)
            return null;

        return new PublicKeyBundle
        {
            Username = user.Username,
            IdentityKeyX25519 = user.IdentityKeyX25519,
            SigningKeyEd25519 = user.SigningKeyEd25519,
            RegisteredAt = user.RegisteredAt
        };
    }

    /// <summary>
    /// Проверка че base64 string-ът декодира до точно очаквания брой байтове.
    /// </summary>
    private static bool IsValidBase64Key(string base64, int expectedRawBytes)
    {
        if (string.IsNullOrWhiteSpace(base64))
            return false;

        try
        {
            var decoded = Convert.FromBase64String(base64);
            return decoded.Length == expectedRawBytes;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

/// <summary>
/// Резултат от регистрация — успех с детайли или провал със съобщение.
/// </summary>
public sealed record RegisterResult
{
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }
    public int? UserId { get; init; }
    public string? Username { get; init; }
    public DateTimeOffset? RegisteredAt { get; init; }

    public static RegisterResult Ok(int userId, string username, DateTimeOffset registeredAt)
        => new() { Success = true, UserId = userId, Username = username, RegisteredAt = registeredAt };

    public static RegisterResult Fail(string message)
        => new() { Success = false, ErrorMessage = message };
}

/// <summary>Резултат от смяна на имейл/username.</summary>
public sealed record UpdateResult
{
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }

    public static UpdateResult Ok() => new() { Success = true };
    public static UpdateResult Fail(string message) => new() { Success = false, ErrorMessage = message };
}