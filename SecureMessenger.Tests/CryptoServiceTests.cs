using System.Text;
using SecureMessenger.Shared.Crypto;
using Xunit;

namespace SecureMessenger.Tests;

public class CryptoServiceTests
{
    [Fact]
    public void X25519_KeyPair_GeneratesCorrectSizes()
    {
        var (publicKey, privateKey) = CryptoService.GenerateX25519KeyPair();

        Assert.Equal(32, publicKey.Length);
        Assert.Equal(32, privateKey.Length);
    }

    [Fact]
    public void Ed25519_SignAndVerify_RoundTrip()
    {
        var (publicKey, privateKey) = CryptoService.GenerateEd25519KeyPair();
        var data = Encoding.UTF8.GetBytes("Тестово съобщение за подпис");

        var signature = CryptoService.Sign(data, privateKey);
        var isValid = CryptoService.Verify(data, signature, publicKey);

        Assert.True(isValid);
    }

    [Fact]
    public void Ed25519_Verify_FailsForTamperedData()
    {
        var (publicKey, privateKey) = CryptoService.GenerateEd25519KeyPair();
        var originalData = Encoding.UTF8.GetBytes("Оригинално съобщение");
        var tamperedData = Encoding.UTF8.GetBytes("Променено съобщение");

        var signature = CryptoService.Sign(originalData, privateKey);
        var isValid = CryptoService.Verify(tamperedData, signature, publicKey);

        Assert.False(isValid);
    }

    [Fact]
    public void X25519_KeyAgreement_BothPartiesDeriveSameKey()
    {
        // Alice и Bob генерират keypairs независимо
        var (alicePublic, alicePrivate) = CryptoService.GenerateX25519KeyPair();
        var (bobPublic, bobPrivate) = CryptoService.GenerateX25519KeyPair();

        // Всеки прави agreement със своя private + чуждия public ключ
        var aliceDerivedKey = CryptoService.DeriveSharedKey(alicePrivate, bobPublic);
        var bobDerivedKey = CryptoService.DeriveSharedKey(bobPrivate, alicePublic);

        // ОЧАКВАМЕ да са идентични — това е магията на ECDH
        Assert.Equal(aliceDerivedKey, bobDerivedKey);
        Assert.Equal(32, aliceDerivedKey.Length);
    }

    [Fact]
    public void AesGcm_EncryptDecrypt_RoundTrip()
    {
        var key = new byte[32];
        Random.Shared.NextBytes(key);
        var plaintext = Encoding.UTF8.GetBytes("Поверително съобщение между Алис и Боб");

        var (nonce, ciphertext) = CryptoService.EncryptAesGcm(plaintext, key);
        var decrypted = CryptoService.DecryptAesGcm(nonce, ciphertext, key);

        Assert.Equal(plaintext, decrypted);
        Assert.Equal(12, nonce.Length);
    }

    [Fact]
    public void AesGcm_Decrypt_FailsForTamperedCiphertext()
    {
        var key = new byte[32];
        Random.Shared.NextBytes(key);
        var plaintext = Encoding.UTF8.GetBytes("Оригинално");

        var (nonce, ciphertext) = CryptoService.EncryptAesGcm(plaintext, key);

        // Tamper-ваме един байт от ciphertext-а
        ciphertext[0] ^= 0xFF;

        // GCM-ът трябва да хвърли изключение защото tag-ът няма да съвпадне
        Assert.ThrowsAny<Exception>(() => CryptoService.DecryptAesGcm(nonce, ciphertext, key));
    }

    [Fact]
    public void EndToEnd_AliceEncryptsBobDecrypts_FullFlow()
    {
        // Това е симулация на цял E2EE поток без сървъра.
        // Ако този тест мине, имаме работещ minimal viable E2EE.

        // 1. Bob има постоянен X25519 keypair (registration time)
        var (bobIdentityPublic, bobIdentityPrivate) = CryptoService.GenerateX25519KeyPair();

        // 2. Alice иска да прати съобщение на Bob
        var message = "Здравей Боб! Това е тайно съобщение."u8.ToArray();

        // 3. Alice генерира ефемерен keypair само за това съобщение
        var (aliceEphemeralPublic, aliceEphemeralPrivate) = CryptoService.GenerateX25519KeyPair();

        // 4. Alice прави ECDH с ефемерния си private + публичния на Bob
        var aliceMessageKey = CryptoService.DeriveSharedKey(aliceEphemeralPrivate, bobIdentityPublic);

        // 5. Alice шифрова съобщението
        var (nonce, ciphertext) = CryptoService.EncryptAesGcm(message, aliceMessageKey);

        // ===== Сега envelope-ът пътува през сървъра до Bob =====
        // Сървърът вижда: bobIdentityPublic (вече знае от регистрацията),
        //                  aliceEphemeralPublic, nonce, ciphertext.
        // НЕ вижда: никое от двете plaintext, никой private key, никой shared secret.

        // 6. Bob получава envelope-а и прави ECDH с СВОЯ private + ефемерния public на Alice
        var bobMessageKey = CryptoService.DeriveSharedKey(bobIdentityPrivate, aliceEphemeralPublic);

        // 7. Двата ключа трябва да са идентични
        Assert.Equal(aliceMessageKey, bobMessageKey);

        // 8. Bob дешифрова
        var decrypted = CryptoService.DecryptAesGcm(nonce, ciphertext, bobMessageKey);

        // 9. Plaintext-ът съвпада с оригинала
        Assert.Equal(message, decrypted);
    }
    // ============================================================
    // SAFETY NUMBERS (MITM защита)
    // ============================================================

    [Fact]
    public void SafetyNumber_IsCommutative_SameForBothParties()
    {
        // Alice и Bob трябва да изчислят същия safety number
        // от ключовете които виждат (независимо от реда на параметрите)
        var (alicePublic, _) = CryptoService.GenerateX25519KeyPair();
        var (bobPublic, _) = CryptoService.GenerateX25519KeyPair();

        var aliceComputes = CryptoService.ComputeSafetyNumber(alicePublic, bobPublic);
        var bobComputes = CryptoService.ComputeSafetyNumber(bobPublic, alicePublic);

        Assert.Equal(aliceComputes, bobComputes);
    }

    [Fact]
    public void SafetyNumber_IsDeterministic_SameKeysSameResult()
    {
        var (key1, _) = CryptoService.GenerateX25519KeyPair();
        var (key2, _) = CryptoService.GenerateX25519KeyPair();

        var first = CryptoService.ComputeSafetyNumber(key1, key2);
        var second = CryptoService.ComputeSafetyNumber(key1, key2);

        Assert.Equal(first, second);
    }

    [Fact]
    public void SafetyNumber_DiffersWhenKeyIsReplaced_DetectsMitm()
    {
        // Симулация на MITM атака:
        // Истински scenario: Alice + Bob → safety number A
        // MITM scenario:     Alice + Attacker → safety number B
        // A ≠ B → атакуващият се разкрива
        var (alicePublic, _) = CryptoService.GenerateX25519KeyPair();
        var (bobPublic, _) = CryptoService.GenerateX25519KeyPair();
        var (attackerPublic, _) = CryptoService.GenerateX25519KeyPair();

        var legitimateNumber = CryptoService.ComputeSafetyNumber(alicePublic, bobPublic);
        var mitmNumber = CryptoService.ComputeSafetyNumber(alicePublic, attackerPublic);

        Assert.NotEqual(legitimateNumber, mitmNumber);
    }

    [Fact]
    public void SafetyNumber_HasCorrectFormat()
    {
        // Очакван формат: 12 групи от 5 цифри, разделени с интервал
        // Общо: 12 * 5 + 11 = 71 символа
        var (key1, _) = CryptoService.GenerateX25519KeyPair();
        var (key2, _) = CryptoService.GenerateX25519KeyPair();

        var number = CryptoService.ComputeSafetyNumber(key1, key2);

        var groups = number.Split(' ');
        Assert.Equal(6, groups.Length); // 6 групи от 5 цифри = 30 цифри
        Assert.All(groups, g =>
        {
            Assert.Equal(5, g.Length);
            Assert.True(g.All(char.IsDigit));
        });
    }

    [Fact]
    public void SafetyNumber_RejectsInvalidKeyLength()
    {
        var invalidKey = new byte[16]; // не е 32 байта
        var validKey = new byte[32];

        Assert.Throws<ArgumentException>(() =>
            CryptoService.ComputeSafetyNumber(invalidKey, validKey));
    }
}