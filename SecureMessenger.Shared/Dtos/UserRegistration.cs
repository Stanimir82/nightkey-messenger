namespace SecureMessenger.Shared.Dtos;

/// <summary>
/// Payload, който клиентът изпраща при регистрация на нов потребител.
/// Съдържа само ПУБЛИЧНИ ключове — частните никога не напускат устройството.
/// </summary>
public sealed record UserRegistration
{
    /// <summary>
    /// Желаният username. Сървърът проверява за уникалност.
    /// </summary>
    public required string Username { get; init; }

    /// <summary>
    /// Публичен X25519 ключ за key agreement.
    /// Base64 encoded, 32 байта raw.
    /// </summary>
    public required string IdentityKeyX25519 { get; init; }

    /// <summary>
    /// Публичен Ed25519 ключ за подписи.
    /// Base64 encoded, 32 байта raw.
    /// </summary>
    public required string SigningKeyEd25519 { get; init; }

    /// <summary>
    /// Подпис на username с Ed25519 частния ключ.
    /// Доказва на сървъра, че клиентът наистина владее частния ключ
    /// съответстващ на изпратения публичен — иначе всеки може да регистрира
    /// чужди публични ключове.
    /// Base64 encoded.
    /// </summary>
    public required string ProofOfPossession { get; init; }

    /// <summary>
    /// Имейл адрес — използва се САМО за 2FA (еднократен код), когато
    /// устройството няма пръстов сензор. Не участва в login-а.
    ///
    /// Nullable за обратна съвместимост, но новите регистрации го подават.
    /// </summary>
    public string? Email { get; init; }

    /// <summary>
    /// Частен X25519 ключ (base64) — по избор, за server-side възстановяване.
    /// Ако е подаден заедно с подписващия частен ключ, сървърът ги пази шифровани,
    /// за да може акаунтът да се възстанови от ново устройство (username+имейл+2FA).
    /// </summary>
    public string? IdentityPrivateKeyX25519 { get; init; }

    /// <summary>
    /// Частен Ed25519 ключ (base64) — по избор, за server-side възстановяване.
    /// </summary>
    public string? SigningPrivateKeyEd25519 { get; init; }
}