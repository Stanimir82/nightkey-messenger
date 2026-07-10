using SecureMessenger.Shared.Crypto;
using System.Text.Json;

namespace SecureMessenger.Client.Services;

/// <summary>
/// Управлява частните ключове на потребителя в защитеното хранилище на устройството.
/// 
/// На Windows използва SecureStorage → DPAPI, който криптира данните
/// с ключ, привързан към текущия Windows user account.
/// 
/// За тестване с няколко профила на същата машина (alice + bob),
/// използваме profile prefix в имената на ключовете.
/// </summary>
public class KeyStorageService
{
    private const string IdentityPrivateKeyName = "identity_x25519_private";
    private const string IdentityPublicKeyName = "identity_x25519_public";
    private const string SigningPrivateKeyName = "signing_ed25519_private";
    private const string SigningPublicKeyName = "signing_ed25519_public";
    private const string UsernameName = "username";
    private const string EmailName = "email";
    private const string TokenName = "jwt_token";

    private readonly string _profilePrefix;

    public KeyStorageService()
    {
        // Profile се чете от environment variable SECUREMSG_PROFILE.
        // Това позволява да пускаме едновременно alice и umit на същата машина.
        var profileName = Environment.GetEnvironmentVariable("SECUREMSG_PROFILE") ?? "default";
        _profilePrefix = $"{profileName}_";
    }

    /// <summary>
    /// Запазва пълния keypair + username. Извиква се веднъж при регистрация.
    /// </summary>
    public async Task SaveKeysAsync(
        string username,
        byte[] identityPublic, byte[] identityPrivate,
        byte[] signingPublic, byte[] signingPrivate)
    {
        await SecureStorage.SetAsync(_profilePrefix + UsernameName, username);
        await SecureStorage.SetAsync(_profilePrefix + IdentityPublicKeyName, Convert.ToBase64String(identityPublic));
        await SecureStorage.SetAsync(_profilePrefix + IdentityPrivateKeyName, Convert.ToBase64String(identityPrivate));
        await SecureStorage.SetAsync(_profilePrefix + SigningPublicKeyName, Convert.ToBase64String(signingPublic));
        await SecureStorage.SetAsync(_profilePrefix + SigningPrivateKeyName, Convert.ToBase64String(signingPrivate));
    }

    public async Task<string?> GetUsernameAsync()
        => await SecureStorage.GetAsync(_profilePrefix + UsernameName);

    public async Task SaveUsernameAsync(string username)
        => await SecureStorage.SetAsync(_profilePrefix + UsernameName, username);

    public async Task SaveEmailAsync(string email)
        => await SecureStorage.SetAsync(_profilePrefix + EmailName, email);

    public async Task<string?> GetEmailAsync()
        => await SecureStorage.GetAsync(_profilePrefix + EmailName);

    public async Task<byte[]?> GetIdentityPrivateKeyAsync()
    {
        var b64 = await SecureStorage.GetAsync(_profilePrefix + IdentityPrivateKeyName);
        return b64 is null ? null : Convert.FromBase64String(b64);
    }

    public async Task<byte[]?> GetIdentityPublicKeyAsync()
    {
        var b64 = await SecureStorage.GetAsync(_profilePrefix + IdentityPublicKeyName);
        return b64 is null ? null : Convert.FromBase64String(b64);
    }

    public async Task<byte[]?> GetSigningPrivateKeyAsync()
    {
        var b64 = await SecureStorage.GetAsync(_profilePrefix + SigningPrivateKeyName);
        return b64 is null ? null : Convert.FromBase64String(b64);
    }

    public async Task<byte[]?> GetSigningPublicKeyAsync()
    {
        var b64 = await SecureStorage.GetAsync(_profilePrefix + SigningPublicKeyName);
        return b64 is null ? null : Convert.FromBase64String(b64);
    }

    public async Task SaveTokenAsync(string token)
        => await SecureStorage.SetAsync(_profilePrefix + TokenName, token);

    public async Task<string?> GetTokenAsync()
        => await SecureStorage.GetAsync(_profilePrefix + TokenName);

    /// <summary>
    /// Изтрива само JWT токена (logout), но запазва ключовете на профила.
    /// </summary>
    public void RemoveToken()
        => SecureStorage.Remove(_profilePrefix + TokenName);

    /// <summary>
    /// Дали да НЕ стартираме автоматично входа при отваряне. Вдига се при изричен
    /// изход (Изход), за да не влиза веднага обратно. Сваля се при успешен вход.
    /// </summary>
    public void SetAutoLoginSuppressed(bool suppressed)
        => Preferences.Set(_profilePrefix + "suppress_autologin", suppressed);

    public bool IsAutoLoginSuppressed()
        => Preferences.Get(_profilePrefix + "suppress_autologin", false);

    /// <summary>
    /// Има ли запазен и ВСЕ ОЩЕ ВАЛИДЕН (неизтекъл) JWT токен?
    /// Това позволява "запомни ме" — ако токенът още е валиден (до 24ч),
    /// потребителят влиза директно в чата без нов login.
    /// </summary>
    public async Task<bool> HasValidTokenAsync()
    {
        var token = await GetTokenAsync();
        if (string.IsNullOrWhiteSpace(token))
            return false;

        try
        {
            // JWT = header.payload.signature — четем "exp" от payload-а.
            var parts = token.Split('.');
            if (parts.Length < 2)
                return false;

            var json = DecodeBase64Url(parts[1]);
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("exp", out var expElement))
                return false;

            var expiry = DateTimeOffset.FromUnixTimeSeconds(expElement.GetInt64());
            // Малък буфер, за да не пускаме токен, който изтича всеки момент.
            return expiry > DateTimeOffset.UtcNow.AddMinutes(1);
        }
        catch
        {
            return false;
        }
    }

    private static string DecodeBase64Url(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        var bytes = Convert.FromBase64String(s);
        return System.Text.Encoding.UTF8.GetString(bytes);
    }

    /// <summary>
    /// Изтрива всичко свързано с този профил — за logout или factory reset.
    /// </summary>
    public void ClearAll()
    {
        SecureStorage.Remove(_profilePrefix + UsernameName);
        SecureStorage.Remove(_profilePrefix + EmailName);
        SecureStorage.Remove(_profilePrefix + IdentityPublicKeyName);
        SecureStorage.Remove(_profilePrefix + IdentityPrivateKeyName);
        SecureStorage.Remove(_profilePrefix + SigningPublicKeyName);
        SecureStorage.Remove(_profilePrefix + SigningPrivateKeyName);
        SecureStorage.Remove(_profilePrefix + TokenName);
        Preferences.Remove(_profilePrefix + "suppress_autologin");
    }

    /// <summary>
    /// Има ли вече регистриран потребител в това профилно хранилище?
    /// </summary>
    public async Task<bool> HasRegisteredUserAsync()
    {
        var username = await GetUsernameAsync();
        return !string.IsNullOrWhiteSpace(username);
    }
}