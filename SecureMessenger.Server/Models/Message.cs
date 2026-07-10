using System.ComponentModel.DataAnnotations;

namespace SecureMessenger.Server.Models;

/// <summary>
/// Запис на едно шифровано съобщение в базата.
/// 
/// ВАЖНО: Сървърът пази само шифрованите данни (Ciphertext, Nonce, Signature, etc.).
/// Никога не вижда plaintext-а на съобщението.
/// 
/// Съобщенията се пазят временно — докато получателят дойде онлайн и ги получи.
/// След доставка могат да се изтрият (опционално, в зависимост от политиката).
/// </summary>
public class Message
{
    public int Id { get; set; }

    /// <summary>
    /// Уникален ID на съобщението от клиента (GUID). За deduplication.
    /// </summary>
    [Required]
    public Guid MessageId { get; set; }

    [Required]
    [MaxLength(64)]
    public required string SenderUsername { get; set; }

    [Required]
    [MaxLength(64)]
    public required string RecipientUsername { get; set; }

    /// <summary>
    /// Ефемерен публичен X25519 ключ на подателя (base64).
    /// </summary>
    [Required]
    [MaxLength(64)]
    public required string EphemeralPublicKey { get; set; }

    /// <summary>
    /// 12-байтов nonce за AES-GCM (base64).
    /// </summary>
    [Required]
    [MaxLength(32)]
    public required string Nonce { get; set; }

    /// <summary>
    /// Ciphertext + GCM tag (base64). Може да бъде голям.
    /// </summary>
    [Required]
    public required string Ciphertext { get; set; }

    /// <summary>
    /// Ed25519 подпис от подателя (base64).
    /// </summary>
    [Required]
    [MaxLength(128)]
    public required string Signature { get; set; }

    /// <summary>
    /// Кога подателят е създал envelope-а.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// Кога сървърът го е получил.
    /// </summary>
    public DateTimeOffset ReceivedAt { get; set; }

    /// <summary>
    /// Кога е доставен на получателя (null = още не).
    /// </summary>
    public DateTimeOffset? DeliveredAt { get; set; }
    /// <summary>
    /// Опционален срок на валидност (self-destructing messages).
    /// </summary>
    public DateTimeOffset? ExpiresAt { get; set; }
}