namespace SecureMessenger.Shared.Dtos;

/// <summary>
/// Envelope за криптиран файл, изпращан през HTTP upload endpoint.
/// 
/// За разлика от EncryptedEnvelope (за text съобщения), този се качва
/// през отделен HTTP endpoint и в SignalR съобщението се пази само
/// reference (FileId).
/// </summary>
public class EncryptedFileEnvelope
{
    /// <summary>
    /// Уникален ID на файла, генериран от подателя.
    /// </summary>
    public Guid FileId { get; init; }

    /// <summary>
    /// Username на подателя.
    /// </summary>
    public required string SenderUsername { get; init; }

    /// <summary>
    /// Username на получателя.
    /// </summary>
    public required string RecipientUsername { get; init; }

    /// <summary>
    /// Оригинално име на файла (например "report.pdf"), криптирано.
    /// За да не разкрием на сървъра какъв файл се изпраща.
    /// </summary>
    public required string EncryptedFileName { get; init; }

    /// <summary>
    /// Ефемерен публичен X25519 ключ (forward secrecy).
    /// </summary>
    public required string EphemeralPublicKey { get; init; }

    /// <summary>
    /// Nonce за AES-GCM (12 байта в base64).
    /// </summary>
    public required string Nonce { get; init; }

    /// <summary>
    /// Шифрованото съдържание на файла (base64).
    /// Може да бъде до 20 MB.
    /// </summary>
    public required string Ciphertext { get; init; }

    /// <summary>
    /// Ed25519 подпис над FileId + EphemeralPublicKey + Nonce + Ciphertext.
    /// </summary>
    public required string Signature { get; init; }

    /// <summary>
    /// Размер в байтове на оригиналния (некриптиран) файл — за UI display.
    /// </summary>
    public long OriginalSizeBytes { get; init; }

    /// <summary>
    /// MIME type на файла, ако е известен.
    /// </summary>
    public string? MimeType { get; init; }

    /// <summary>
    /// Кога е създаден envelope-ът.
    /// </summary>
    public DateTimeOffset CreatedAt { get; init; }
}

/// <summary>
/// Reference към файл, изпращан през SignalR в EncryptedEnvelope.
/// Когато съобщението има прикачен файл, в EncryptedEnvelope.AttachmentRef
/// слагаме този обект, който казва на получателя откъде да изтегли файла.
/// </summary>
public class FileAttachmentRef
{
    public Guid FileId { get; init; }
    public long SizeBytes { get; init; }
}