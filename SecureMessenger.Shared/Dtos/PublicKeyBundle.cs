namespace SecureMessenger.Shared.Dtos;

/// <summary>
/// Публичните ключове на един потребител, които сървърът държи и раздава.
/// Сървърът НЕ вижда частните ключове — те живеят само на устройството на потребителя.
/// </summary>
public sealed record PublicKeyBundle
{
    /// <summary>
    /// Уникален username на потребителя (избран при регистрация).
    /// </summary>
    public required string Username { get; init; }

    /// <summary>
    /// Публичен X25519 ключ за key agreement (ECDH).
    /// 32 байта, base64 encoded за пренос през JSON.
    /// </summary>
    public required string IdentityKeyX25519 { get; init; }

    /// <summary>
    /// Публичен Ed25519 ключ за подпис на съобщения и authentication challenges.
    /// 32 байта, base64 encoded.
    /// </summary>
    public required string SigningKeyEd25519 { get; init; }

    /// <summary>
    /// Кога ключовете са регистрирани в сървъра. Полезно за audit и за future key rotation.
    /// </summary>
    public required DateTimeOffset RegisteredAt { get; init; }
}