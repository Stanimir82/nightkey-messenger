using SecureMessenger.Shared.Crypto;
using System.Security.Cryptography;
using System.Text;

namespace SecureMessenger.Server.Services;

/// <summary>
/// Шифрова/дешифрова пакета с частни ключове за възстановяване (at-rest).
/// Ключът се извлича от конфигурацията ("Recovery:Secret", иначе "Jwt:Secret").
///
/// Бел.: това е сървърна защита на ниво база (ако базата изтече, пакетите са
/// шифровани). Сървърът обаче владее ключа за дешифроване — съзнателен
/// компромис с E2E модела заради възстановяване на акаунт.
/// </summary>
public class RecoveryProtector
{
    private readonly byte[] _key;

    public RecoveryProtector(IConfiguration config)
    {
        var secret = config["Recovery:Secret"]
            ?? config["Jwt:Secret"]
            ?? throw new InvalidOperationException("No Recovery:Secret or Jwt:Secret configured.");
        _key = SHA256.HashData(Encoding.UTF8.GetBytes(secret)); // 32 байта
    }

    public string Protect(string plaintext)
    {
        var (nonce, ciphertext) = CryptoService.EncryptAesGcm(Encoding.UTF8.GetBytes(plaintext), _key);
        return Convert.ToBase64String(nonce) + ":" + Convert.ToBase64String(ciphertext);
    }

    public string Unprotect(string stored)
    {
        var parts = stored.Split(':', 2);
        if (parts.Length != 2)
            throw new FormatException("Invalid recovery bundle format.");

        var nonce = Convert.FromBase64String(parts[0]);
        var ciphertext = Convert.FromBase64String(parts[1]);
        var plaintext = CryptoService.DecryptAesGcm(nonce, ciphertext, _key);
        return Encoding.UTF8.GetString(plaintext);
    }
}
