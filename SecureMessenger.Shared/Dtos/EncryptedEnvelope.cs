namespace SecureMessenger.Shared.Dtos;

/// <summary>
/// Едно криптирано съобщение в полет между подател и получател.
/// Сървърът пренася и съхранява ТОЧНО ТОЗИ обект — никога plaintext.
/// </summary>
public sealed record EncryptedEnvelope
{
    /// <summary>
    /// Уникален ID на съобщението (GUID). Полезно за deduplication
    /// и за защита от replay атаки на сървъра.
    /// </summary>
    public required Guid MessageId { get; init; }

    /// <summary>
    /// Username на подателя.
    /// </summary>
    public required string SenderUsername { get; init; }

    /// <summary>
    /// Username на получателя.
    /// </summary>
    public required string RecipientUsername { get; init; }

    /// <summary>
    /// Ефемерен публичен X25519 ключ на подателя за този конкретен envelope.
    /// Получателят го комбинира със своя частен ключ чрез ECDH за derive на shared secret.
    /// 32 байта, base64 encoded.
    /// </summary>
    public required string EphemeralPublicKey { get; init; }

    /// <summary>
    /// 12-байтов nonce за AES-256-GCM. УНИКАЛЕН за всяко съобщение под същия ключ.
    /// Преизползване на (key, nonce) двойка унищожава цялата сигурност на GCM.
    /// Base64 encoded.
    /// </summary>
    public required string Nonce { get; init; }

    /// <summary>
    /// Самият ciphertext + GCM authentication tag, конкатенирани.
    /// Това е plaintext-ът на съобщението след AES-256-GCM шифроване.
    /// Base64 encoded.
    /// </summary>
    public required string Ciphertext { get; init; }

    /// <summary>
    /// Ed25519 подпис от подателя върху (MessageId || EphemeralPublicKey || Nonce || Ciphertext).
    /// Гарантира authenticity — получателят знае че съобщението наистина е от подателя
    /// и не е било tampered with дори от сървъра.
    /// Base64 encoded.
    /// </summary>
    public required string Signature { get; init; }

    /// <summary>
    /// Кога подателят е създал envelope-а (от часовника на подателя).
    /// Защита от replay — получателят отхвърля envelope-и по-стари от X минути.
    /// </summary>
    public required DateTimeOffset CreatedAt { get; init; }
    /// <summary>
    /// Опционален срок на валидност на съобщението (self-destructing messages).
    /// Ако е null — съобщението няма expiration.
    /// Сървърът отказва доставка след изтичането, клиентът го изтрива от UI.
    /// </summary>
    public DateTimeOffset? ExpiresAt { get; init; }
    /// <summary>
    /// Опционална референция към прикачен файл, качен през HTTP endpoint.
    /// Ако е null — съобщението няма прикачен файл.
    /// </summary>
    public FileAttachmentRef? AttachmentRef { get; init; }
}