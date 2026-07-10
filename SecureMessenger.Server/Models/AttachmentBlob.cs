using System.ComponentModel.DataAnnotations;

namespace SecureMessenger.Server.Models;

/// <summary>
/// Шифрован файл (attachment), качен на сървъра.
/// 
/// ВАЖНО: Сървърът пази само Ciphertext + metadata за маршрутизиране.
/// Никога не вижда plaintext-а или името на файла.
/// 
/// Файлът се качва от подателя през HTTP endpoint, после в SignalR
/// съобщението подателят слага само FileId като reference.
/// Получателят сваля файла през HTTP endpoint и го дешифрира локално.
/// </summary>
public class AttachmentBlob
{
    public int Id { get; set; }

    /// <summary>
    /// Уникален ID на файла (GUID), генериран от подателя.
    /// </summary>
    [Required]
    public Guid FileId { get; set; }

    [Required]
    [MaxLength(64)]
    public required string SenderUsername { get; set; }

    [Required]
    [MaxLength(64)]
    public required string RecipientUsername { get; set; }

    /// <summary>
    /// Криптирано име на файла (base64).
    /// </summary>
    [Required]
    public required string EncryptedFileName { get; set; }

    /// <summary>
    /// Ефемерен публичен X25519 ключ (base64).
    /// </summary>
    [Required]
    [MaxLength(64)]
    public required string EphemeralPublicKey { get; set; }

    /// <summary>
    /// Nonce за AES-GCM (base64).
    /// </summary>
    [Required]
    [MaxLength(32)]
    public required string Nonce { get; set; }

    /// <summary>
    /// Криптираното съдържание на файла (base64).
    /// PostgreSQL TEXT колона — може да бъде голяма.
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
    /// Размер на оригиналния файл (за UI).
    /// </summary>
    public long OriginalSizeBytes { get; set; }

    /// <summary>
    /// Опционален MIME type.
    /// </summary>
    [MaxLength(128)]
    public string? MimeType { get; set; }

    /// <summary>
    /// Кога е качен на сървъра.
    /// </summary>
    public DateTimeOffset UploadedAt { get; set; }

    /// <summary>
    /// Оригиналният CreatedAt от клиента (за signature verification).
    /// Това е timestamp-ът от подателя, не от сървъра.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// Кога получателят го е свалил (null = още не).
    /// </summary>
    public DateTimeOffset? DownloadedAt { get; set; }
}