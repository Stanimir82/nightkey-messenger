using System.Security.Cryptography;
using NSec.Cryptography;

namespace SecureMessenger.Shared.Crypto;

/// <summary>
/// Криптографският слой на системата. Изолира всички крипто операции
/// в едно място, за да е лесно за review, тестване и евентуална замяна.
///
/// Алгоритми:
/// - X25519 за key agreement (ECDH)
/// - Ed25519 за подписи
/// - HKDF-SHA256 за key derivation от shared secret
/// - AES-256-GCM за authenticated encryption на payload
/// </summary>
public static class CryptoService
{
    private static readonly KeyAgreementAlgorithm X25519 = KeyAgreementAlgorithm.X25519;
    private static readonly SignatureAlgorithm Ed25519Algo = SignatureAlgorithm.Ed25519;

    // ============================================================
    // KEY GENERATION
    // ============================================================

    /// <summary>
    /// Генерира нов X25519 keypair за key agreement.
    /// Връща (publicKey, privateKey) като raw byte arrays.
    /// Частният ключ ТРЯБВА да се пази в secure storage и никога да не напуска устройството.
    /// </summary>
    public static (byte[] PublicKey, byte[] PrivateKey) GenerateX25519KeyPair()
    {
        var creationParams = new KeyCreationParameters
        {
            ExportPolicy = KeyExportPolicies.AllowPlaintextExport
        };

        using var key = Key.Create(X25519, creationParams);
        var publicKey = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        var privateKey = key.Export(KeyBlobFormat.RawPrivateKey);
        return (publicKey, privateKey);
    }

    /// <summary>
    /// Генерира нов Ed25519 keypair за подписи.
    /// </summary>
    public static (byte[] PublicKey, byte[] PrivateKey) GenerateEd25519KeyPair()
    {
        var creationParams = new KeyCreationParameters
        {
            ExportPolicy = KeyExportPolicies.AllowPlaintextExport
        };

        using var key = Key.Create(Ed25519Algo, creationParams);
        var publicKey = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        var privateKey = key.Export(KeyBlobFormat.RawPrivateKey);
        return (publicKey, privateKey);
    }

    // ============================================================
    // SIGNATURES (Ed25519)
    // ============================================================

    /// <summary>
    /// Подписва произволни данни с Ed25519 частен ключ.
    /// </summary>
    public static byte[] Sign(byte[] data, byte[] ed25519PrivateKey)
    {
        using var key = Key.Import(Ed25519Algo, ed25519PrivateKey, KeyBlobFormat.RawPrivateKey);
        return Ed25519Algo.Sign(key, data);
    }

    /// <summary>
    /// Проверява Ed25519 подпис. Връща true ако подписът е валиден.
    /// </summary>
    public static bool Verify(byte[] data, byte[] signature, byte[] ed25519PublicKey)
    {
        var publicKey = NSec.Cryptography.PublicKey.Import(Ed25519Algo, ed25519PublicKey, KeyBlobFormat.RawPublicKey);
        return Ed25519Algo.Verify(publicKey, data, signature);
    }

    // ============================================================
    // KEY AGREEMENT (X25519 + HKDF)
    // ============================================================

    /// <summary>
    /// Прави X25519 key agreement и derive-ва 32-байтов симетричен ключ
    /// чрез HKDF-SHA256.
    ///
    /// За E2EE: подателят генерира ефемерен X25519 keypair, прави agreement
    /// с публичния ключ на получателя, derive-ва ключ, шифрова payload-а с него,
    /// и праща ефемерния публичен ключ заедно с ciphertext-а. Получателят прави
    /// същото agreement (с СВОЯ частен ключ + ефемерния публичен) и получава
    /// СЪЩИЯ ключ — без да е минал по мрежата.
    /// </summary>
    public static byte[] DeriveSharedKey(byte[] myPrivateKeyX25519, byte[] theirPublicKeyX25519)
    {
        using var myKey = Key.Import(X25519, myPrivateKeyX25519, KeyBlobFormat.RawPrivateKey);
        var theirPublicKey = NSec.Cryptography.PublicKey.Import(X25519, theirPublicKeyX25519, KeyBlobFormat.RawPublicKey);

        using var sharedSecret = X25519.Agree(myKey, theirPublicKey)
            ?? throw new CryptographicException("X25519 key agreement failed.");

        // HKDF-SHA256 derive-ва 32 байта (256 бита) ключ от shared secret-а.
        // Info string-ът осигурява domain separation — ако ползваме същата
        // примитива за друга цел, ще даде ДРУГ ключ.
        var hkdf = KeyDerivationAlgorithm.HkdfSha256;
        var salt = ReadOnlySpan<byte>.Empty;
        var info = "SecureMessenger-v1-message-key"u8;
        return hkdf.DeriveBytes(sharedSecret, salt, info, 32);
    }

    // ============================================================
    // AUTHENTICATED ENCRYPTION (AES-256-GCM)
    // ============================================================

    /// <summary>
    /// Шифрова plaintext с AES-256-GCM. Връща (nonce, ciphertext+tag).
    /// Nonce-ът е 12 байта, генериран произволно за всяко повикване.
    /// Tag-ът е 16 байта, конкатениран към края на ciphertext-а.
    /// </summary>
    public static (byte[] Nonce, byte[] Ciphertext) EncryptAesGcm(byte[] plaintext, byte[] key)
    {
        if (key.Length != 32)
            throw new ArgumentException("AES-256-GCM изисква 32-байтов ключ.", nameof(key));

        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];

        using var aes = new AesGcm(key, tagSizeInBytes: 16);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);

        // Конкатенираме ciphertext + tag за лесен пренос като един blob.
        var combined = new byte[ciphertext.Length + tag.Length];
        Buffer.BlockCopy(ciphertext, 0, combined, 0, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, combined, ciphertext.Length, tag.Length);

        return (nonce, combined);
    }

    /// <summary>
    /// Дешифрова AES-256-GCM ciphertext (с прикачен tag). Хвърля изключение
    /// ако tag-ът не съвпада — това означава че данните са били променени
    /// или ключът/nonce-ът са грешни.
    /// </summary>
    public static byte[] DecryptAesGcm(byte[] nonce, byte[] ciphertextWithTag, byte[] key)
    {
        if (key.Length != 32)
            throw new ArgumentException("AES-256-GCM изисква 32-байтов ключ.", nameof(key));
        if (ciphertextWithTag.Length < 16)
            throw new ArgumentException("Ciphertext-ът е твърде къс — липсва tag.", nameof(ciphertextWithTag));

        var ciphertextLength = ciphertextWithTag.Length - 16;
        var ciphertext = new byte[ciphertextLength];
        var tag = new byte[16];
        Buffer.BlockCopy(ciphertextWithTag, 0, ciphertext, 0, ciphertextLength);
        Buffer.BlockCopy(ciphertextWithTag, ciphertextLength, tag, 0, 16);

        var plaintext = new byte[ciphertextLength];
        using var aes = new AesGcm(key, tagSizeInBytes: 16);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);
        return plaintext;
    }
    /// <summary>
    /// Изчислява детерминистичен fingerprint (safety number) от два публични ключа.
    /// 
    /// Това е защитата срещу MITM атака: Alice и Bob изчисляват safety number-а
    /// от ключовете които виждат, и го сравняват по доверен канал (телефон, среща).
    /// Ако числата съвпадат — няма MITM. Ако се различават — има атакуващ.
    /// 
    /// Алгоритъм:
    /// 1. Сортираме двата публични ключа (за commutativity — Alice и Bob получават същия резултат)
    /// 2. SHA-256 хеш на конкатенираните ключове
    /// 3. Първите 30 байта (240 бита) → 60-цифрено число в групи от 5
    /// 
    /// Резултат изглежда така: 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890
    /// (60 цифри, лесно за четене по телефон)
    /// </summary>
    public static string ComputeSafetyNumber(byte[] myIdentityPublicKey, byte[] theirIdentityPublicKey)
    {
        if (myIdentityPublicKey.Length != 32 || theirIdentityPublicKey.Length != 32)
            throw new ArgumentException("X25519 public keys must be 32 bytes.");

        // Сортираме лексикографски — за да е същият резултат от двете страни
        var sorted = new[] { myIdentityPublicKey, theirIdentityPublicKey }
            .OrderBy(k => Convert.ToHexString(k))
            .ToArray();

        var combined = new byte[64];
        Buffer.BlockCopy(sorted[0], 0, combined, 0, 32);
        Buffer.BlockCopy(sorted[1], 0, combined, 32, 32);

        var hash = System.Security.Cryptography.SHA256.HashData(combined);

        // Превръщаме първите 30 байта в 60 цифри (групи от 5)
        var sb = new System.Text.StringBuilder();
        for (int i = 0; i < 30; i += 5)
        {
            if (i > 0) sb.Append(' ');
            // 5 байта = 40 бита ≈ 12 десетични цифри max
            // Взимаме 5 цифри от всеки блок от 5 байта (mod 100000)
            var blockValue = BitConverter.ToUInt32(hash, i);
            sb.Append((blockValue % 100000).ToString("D5"));
        }

        return sb.ToString();
    }
}