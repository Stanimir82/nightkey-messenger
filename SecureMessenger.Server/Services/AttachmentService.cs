using Microsoft.EntityFrameworkCore;
using SecureMessenger.Server.Data;
using SecureMessenger.Server.Models;
using SecureMessenger.Shared.Dtos;

namespace SecureMessenger.Server.Services;

/// <summary>
/// Бизнес логика за работа с attachment blobs.
/// </summary>
public class AttachmentService
{
    /// <summary>
    /// Максимален размер на base64-encoded ciphertext в byte-ове.
    /// 20 MB plaintext * 1.33 (base64 overhead) ≈ 28 MB.
    /// Reservаме малко повече за safety: 32 MB.
    /// </summary>
    public const int MaxCiphertextLength = 32 * 1024 * 1024;

    private readonly MessengerDbContext _db;
    private readonly ILogger<AttachmentService> _logger;

    public AttachmentService(MessengerDbContext db, ILogger<AttachmentService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <summary>
    /// Качва нов encrypted blob.
    /// </summary>
    public async Task<UploadResult> UploadAsync(
        EncryptedFileEnvelope envelope,
        string authenticatedUsername,
        CancellationToken ct = default)
    {
        // 1. Sender spoofing protection
        if (envelope.SenderUsername != authenticatedUsername)
        {
            _logger.LogWarning("User '{User}' tried to upload file claiming to be from '{Claimed}'",
                authenticatedUsername, envelope.SenderUsername);
            return UploadResult.Fail("Sender mismatch.");
        }

        // 2. Размер валидация
        if (string.IsNullOrEmpty(envelope.Ciphertext) || envelope.Ciphertext.Length > MaxCiphertextLength)
        {
            return UploadResult.Fail($"Ciphertext too large. Max {MaxCiphertextLength / (1024 * 1024)} MB allowed.");
        }

        // 3. Получателят съществува ли
        var recipientExists = await _db.Users
            .AnyAsync(u => u.Username == envelope.RecipientUsername, ct);
        if (!recipientExists)
            return UploadResult.Fail($"Recipient '{envelope.RecipientUsername}' not found.");

        // 4. Duplicate check
        var alreadyExists = await _db.AttachmentBlobs
            .AnyAsync(a => a.FileId == envelope.FileId, ct);
        if (alreadyExists)
        {
            _logger.LogWarning("Duplicate file upload {FileId} from '{Sender}'",
                envelope.FileId, authenticatedUsername);
            return UploadResult.Fail("File already exists.");
        }

        // 5. Запис в базата
        var blob = new AttachmentBlob
        {
            FileId = envelope.FileId,
            SenderUsername = envelope.SenderUsername,
            RecipientUsername = envelope.RecipientUsername,
            EncryptedFileName = envelope.EncryptedFileName,
            EphemeralPublicKey = envelope.EphemeralPublicKey,
            Nonce = envelope.Nonce,
            Ciphertext = envelope.Ciphertext,
            Signature = envelope.Signature,
            OriginalSizeBytes = envelope.OriginalSizeBytes,
            MimeType = envelope.MimeType,
            UploadedAt = DateTimeOffset.UtcNow,
            CreatedAt = envelope.CreatedAt
        };

        _db.AttachmentBlobs.Add(blob);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "File {FileId} uploaded by '{Sender}' for '{Recipient}', size={Size} bytes",
            envelope.FileId, envelope.SenderUsername, envelope.RecipientUsername, envelope.OriginalSizeBytes);

        return UploadResult.Ok(envelope.FileId);
    }

    /// <summary>
    /// Извлича encrypted blob за свалянe от получателя.
    /// </summary>
    public async Task<DownloadResult> DownloadAsync(
        Guid fileId,
        string authenticatedUsername,
        CancellationToken ct = default)
    {
        var blob = await _db.AttachmentBlobs
            .FirstOrDefaultAsync(a => a.FileId == fileId, ct);

        if (blob is null)
            return DownloadResult.Fail("File not found.");

        // Само получателят може да сваля файла
        if (blob.RecipientUsername != authenticatedUsername)
        {
            _logger.LogWarning("User '{User}' tried to download file {FileId} not addressed to them",
                authenticatedUsername, fileId);
            return DownloadResult.Fail("Access denied.");
        }

        // Маркираме като downloaded
        if (blob.DownloadedAt is null)
        {
            blob.DownloadedAt = DateTimeOffset.UtcNow;
            await _db.SaveChangesAsync(ct);
        }

        var envelope = new EncryptedFileEnvelope
        {
            FileId = blob.FileId,
            SenderUsername = blob.SenderUsername,
            RecipientUsername = blob.RecipientUsername,
            EncryptedFileName = blob.EncryptedFileName,
            EphemeralPublicKey = blob.EphemeralPublicKey,
            Nonce = blob.Nonce,
            Ciphertext = blob.Ciphertext,
            Signature = blob.Signature,
            OriginalSizeBytes = blob.OriginalSizeBytes,
            MimeType = blob.MimeType,
            CreatedAt = blob.CreatedAt
        };

        _logger.LogInformation("File {FileId} downloaded by '{User}'", fileId, authenticatedUsername);
        return DownloadResult.Ok(envelope);
    }
}

public sealed record UploadResult
{
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }
    public Guid? FileId { get; init; }

    public static UploadResult Ok(Guid fileId) => new() { Success = true, FileId = fileId };
    public static UploadResult Fail(string error) => new() { Success = false, ErrorMessage = error };
}

public sealed record DownloadResult
{
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }
    public EncryptedFileEnvelope? Envelope { get; init; }

    public static DownloadResult Ok(EncryptedFileEnvelope envelope) => new() { Success = true, Envelope = envelope };
    public static DownloadResult Fail(string error) => new() { Success = false, ErrorMessage = error };
}