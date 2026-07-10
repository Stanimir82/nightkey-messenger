using Microsoft.AspNetCore.SignalR.Client;
using SecureMessenger.Shared.Crypto;
using SecureMessenger.Shared.Dtos;
using System.Text;

namespace SecureMessenger.Client.Services;

/// <summary>
/// Управлява SignalR connection-а и предоставя API за изпращане/получаване
/// на E2EE криптирани съобщения.
/// </summary>
public class ChatService : IAsyncDisposable
{
    private readonly KeyStorageService _keyStorage;
    private readonly ApiClient _api;
    private HubConnection? _hub;

    private const string ServerBaseUrl = "http://192.168.0.100:5182";

    public ChatService(KeyStorageService keyStorage, ApiClient api)
    {
        _keyStorage = keyStorage;
        _api = api;
    }

    public event EventHandler<DecryptedMessage>? MessageReceived;
    public event EventHandler<string>? ConnectionStateChanged;

    /// <summary>Друг потребител е сменил името си (старо, ново) — за да обновим локалната история.</summary>
    public event EventHandler<RenameNotice>? UserRenamed;

    public bool IsConnected => _hub?.State == HubConnectionState.Connected;

    public async Task<bool> ConnectAsync()
    {
        if (_hub is not null && _hub.State != HubConnectionState.Disconnected)
            return true;

        var token = await _keyStorage.GetTokenAsync();
        if (string.IsNullOrEmpty(token))
        {
            ConnectionStateChanged?.Invoke(this, "No JWT — login first.");
            return false;
        }

        _hub = new HubConnectionBuilder()
            .WithUrl($"{ServerBaseUrl}/hubs/messages",
                options => options.AccessTokenProvider = () => Task.FromResult<string?>(token))
            .WithAutomaticReconnect()
            .Build();

        _hub.On<EncryptedEnvelope>("ReceiveMessage", async envelope =>
        {
            try
            {
                var decrypted = await DecryptEnvelopeAsync(envelope);
                MessageReceived?.Invoke(this, decrypted);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Failed to decrypt: {ex.Message}");
            }
        });

        _hub.On<RenameNotice>("UserRenamed", notice =>
        {
            UserRenamed?.Invoke(this, notice);
        });

        _hub.Reconnecting += _ => { ConnectionStateChanged?.Invoke(this, "Reconnecting..."); return Task.CompletedTask; };
        _hub.Reconnected += _ => { ConnectionStateChanged?.Invoke(this, "Reconnected."); return Task.CompletedTask; };
        _hub.Closed += ex =>
        {
            var msg = ex is null ? "Disconnected (clean)." : $"Disconnected: {ex.GetType().Name}: {ex.Message}";
            ConnectionStateChanged?.Invoke(this, msg);
            return Task.CompletedTask;
        };

        try
        {
            await _hub.StartAsync();
            ConnectionStateChanged?.Invoke(this, "Connected.");
            return true;
        }
        catch (Exception ex)
        {
            var fullError = $"Connect failed: {ex.GetType().Name}: {ex.Message}";
            if (ex.InnerException is not null)
                fullError += $" → Inner: {ex.InnerException.GetType().Name}: {ex.InnerException.Message}";
            ConnectionStateChanged?.Invoke(this, fullError);
            return false;
        }
    }

    public async Task<SendResult> SendMessageAsync(
        string recipientUsername,
        string plaintext,
        TimeSpan? expiresIn = null,
        FileAttachmentRef? attachmentRef = null)
    {
        if (_hub is null || _hub.State != HubConnectionState.Connected)
            return SendResult.Fail("Not connected.");

        var senderUsername = await _keyStorage.GetUsernameAsync();
        if (senderUsername is null)
            return SendResult.Fail("No registered user.");

        var recipientKeysResult = await _api.GetPublicKeysAsync(recipientUsername);
        if (!recipientKeysResult.Success)
            return SendResult.Fail($"Cannot get recipient keys: {recipientKeysResult.ErrorMessage}");

        var recipientIdentityPublicKey = Convert.FromBase64String(
            recipientKeysResult.Data!.IdentityKeyX25519);

        var (ephemeralPublic, ephemeralPrivate) = CryptoService.GenerateX25519KeyPair();
        var messageKey = CryptoService.DeriveSharedKey(ephemeralPrivate, recipientIdentityPublicKey);

        var plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
        var (nonce, ciphertext) = CryptoService.EncryptAesGcm(plaintextBytes, messageKey);

        var messageId = Guid.NewGuid();
        var createdAt = DateTimeOffset.UtcNow;
        var expiresAt = expiresIn.HasValue ? createdAt.Add(expiresIn.Value) : (DateTimeOffset?)null;
        var dataToSign = BuildSignablePayload(
            messageId, ephemeralPublic, nonce, ciphertext, senderUsername, recipientUsername, createdAt);

        var signingPrivate = await _keyStorage.GetSigningPrivateKeyAsync()
            ?? throw new InvalidOperationException("No signing key.");
        var signature = CryptoService.Sign(dataToSign, signingPrivate);

        var envelope = new EncryptedEnvelope
        {
            MessageId = messageId,
            SenderUsername = senderUsername,
            RecipientUsername = recipientUsername,
            EphemeralPublicKey = Convert.ToBase64String(ephemeralPublic),
            Nonce = Convert.ToBase64String(nonce),
            Ciphertext = Convert.ToBase64String(ciphertext),
            Signature = Convert.ToBase64String(signature),
            CreatedAt = createdAt,
            ExpiresAt = expiresAt,
            AttachmentRef = attachmentRef
        };

        try
        {
            await _hub.InvokeAsync("SendMessage", envelope);
            return SendResult.Ok(messageId);
        }
        catch (Exception ex)
        {
            return SendResult.Fail($"Send failed: {ex.Message}");
        }
    }

    public async Task<SendFileResult> SendFileAsync(
        string recipientUsername,
        string fileName,
        byte[] fileBytes,
        string? mimeType = null,
        TimeSpan? expiresIn = null)
    {
        if (_hub is null || _hub.State != HubConnectionState.Connected)
            return SendFileResult.Fail("Not connected.");

        if (fileBytes.Length > 20 * 1024 * 1024)
            return SendFileResult.Fail("File exceeds 20 MB limit.");

        var senderUsername = await _keyStorage.GetUsernameAsync();
        if (senderUsername is null)
            return SendFileResult.Fail("No registered user.");

        var recipientKeysResult = await _api.GetPublicKeysAsync(recipientUsername);
        if (!recipientKeysResult.Success)
            return SendFileResult.Fail($"Cannot get recipient keys: {recipientKeysResult.ErrorMessage}");

        var recipientIdentityPublicKey = Convert.FromBase64String(
            recipientKeysResult.Data!.IdentityKeyX25519);

        var (ephemeralPublic, ephemeralPrivate) = CryptoService.GenerateX25519KeyPair();
        var fileKey = CryptoService.DeriveSharedKey(ephemeralPrivate, recipientIdentityPublicKey);
        var (fileNonce, fileCiphertext) = CryptoService.EncryptAesGcm(fileBytes, fileKey);

        var fileNameBytes = Encoding.UTF8.GetBytes(fileName);
        var (nameNonce, nameCiphertext) = CryptoService.EncryptAesGcm(fileNameBytes, fileKey);

        var encryptedFileName = Convert.ToBase64String(
            nameNonce.Concat(nameCiphertext).ToArray());

        var fileId = Guid.NewGuid();
        var createdAt = DateTimeOffset.UtcNow;
        var dataToSign = BuildFileSignablePayload(
            fileId, ephemeralPublic, fileNonce, fileCiphertext,
            senderUsername, recipientUsername, createdAt);

        var signingPrivate = await _keyStorage.GetSigningPrivateKeyAsync()
            ?? throw new InvalidOperationException("No signing key.");
        var signature = CryptoService.Sign(dataToSign, signingPrivate);

        var fileEnvelope = new EncryptedFileEnvelope
        {
            FileId = fileId,
            SenderUsername = senderUsername,
            RecipientUsername = recipientUsername,
            EncryptedFileName = encryptedFileName,
            EphemeralPublicKey = Convert.ToBase64String(ephemeralPublic),
            Nonce = Convert.ToBase64String(fileNonce),
            Ciphertext = Convert.ToBase64String(fileCiphertext),
            Signature = Convert.ToBase64String(signature),
            OriginalSizeBytes = fileBytes.Length,
            MimeType = mimeType,
            CreatedAt = createdAt
        };

        var uploadResult = await _api.UploadAttachmentAsync(fileEnvelope);
        if (!uploadResult.Success)
            return SendFileResult.Fail($"Upload failed: {uploadResult.ErrorMessage}");

        var notificationText = $"📎 Файл: {fileName} ({FormatSize(fileBytes.Length)})";
        var sendResult = await SendMessageAsync(
            recipientUsername,
            notificationText,
            expiresIn,
            new FileAttachmentRef
            {
                FileId = fileId,
                SizeBytes = fileBytes.Length
            });

        if (!sendResult.Success)
            return SendFileResult.Fail($"Notification failed: {sendResult.ErrorMessage}");

        return SendFileResult.Ok(fileId, sendResult.MessageId!.Value);
    }

    /// <summary>
    /// Сваля и дешифрира прикачен файл по FileId.
    /// </summary>
    public async Task<DownloadFileResult> DownloadFileAsync(Guid fileId)
    {
        var downloadResult = await _api.DownloadAttachmentAsync(fileId);
        if (!downloadResult.Success)
            return DownloadFileResult.Fail($"Download failed: {downloadResult.ErrorMessage}");

        var envelope = downloadResult.Data!;

        try
        {
            var senderKeysResult = await _api.GetPublicKeysAsync(envelope.SenderUsername);
            if (!senderKeysResult.Success)
                return DownloadFileResult.Fail($"Cannot get sender keys: {senderKeysResult.ErrorMessage}");

            var senderSigningPublic = Convert.FromBase64String(senderKeysResult.Data!.SigningKeyEd25519);

            var ephemeralPublic = Convert.FromBase64String(envelope.EphemeralPublicKey);
            var fileNonce = Convert.FromBase64String(envelope.Nonce);
            var fileCiphertext = Convert.FromBase64String(envelope.Ciphertext);
            var signature = Convert.FromBase64String(envelope.Signature);

            var dataToVerify = BuildFileSignablePayload(
                envelope.FileId, ephemeralPublic, fileNonce, fileCiphertext,
                envelope.SenderUsername, envelope.RecipientUsername, envelope.CreatedAt);

            var signatureValid = CryptoService.Verify(dataToVerify, signature, senderSigningPublic);
            if (!signatureValid)
                return DownloadFileResult.Fail("Signature verification failed!");

            var myIdentityPrivate = await _keyStorage.GetIdentityPrivateKeyAsync()
                ?? throw new InvalidOperationException("No identity key.");

            var fileKey = CryptoService.DeriveSharedKey(myIdentityPrivate, ephemeralPublic);
            var fileBytes = CryptoService.DecryptAesGcm(fileNonce, fileCiphertext, fileKey);

            var encryptedNameRaw = Convert.FromBase64String(envelope.EncryptedFileName);
            const int nonceSize = 12;
            if (encryptedNameRaw.Length < nonceSize + 1)
                return DownloadFileResult.Fail("Invalid encrypted file name format.");

            var nameNonce = encryptedNameRaw[..nonceSize];
            var nameCiphertext = encryptedNameRaw[nonceSize..];
            var fileNameBytes = CryptoService.DecryptAesGcm(nameNonce, nameCiphertext, fileKey);
            var fileName = Encoding.UTF8.GetString(fileNameBytes);

            var analyzer = new SecureMessenger.Shared.FileSafety.FileSafetyAnalyzer();
            var analysis = analyzer.Analyze(fileBytes, fileName);

            return DownloadFileResult.Ok(fileName, fileBytes, analysis);
        }
        catch (Exception ex)
        {
            return DownloadFileResult.Fail($"Decryption failed: {ex.Message}");
        }
    }
    /// <summary>
    /// Извлича публичния X25519 identity ключ на получателя от сървъра.
    /// Използва се за изчисляване на safety number за защита от MITM.
    /// </summary>
    public async Task<RecipientKeyResult> GetRecipientPublicKeyAsync(string recipientUsername)
    {
        var result = await _api.GetPublicKeysAsync(recipientUsername);
        if (!result.Success)
            return RecipientKeyResult.Fail(result.ErrorMessage ?? "Unknown error");

        try
        {
            var publicKey = Convert.FromBase64String(result.Data!.IdentityKeyX25519);
            return RecipientKeyResult.Ok(publicKey);
        }
        catch (Exception ex)
        {
            return RecipientKeyResult.Fail($"Invalid key format: {ex.Message}");
        }
    }

    private async Task<DecryptedMessage> DecryptEnvelopeAsync(EncryptedEnvelope envelope)
    {
        var senderKeysResult = await _api.GetPublicKeysAsync(envelope.SenderUsername);
        if (!senderKeysResult.Success)
            throw new InvalidOperationException($"Cannot get sender keys: {senderKeysResult.ErrorMessage}");

        var senderSigningPublic = Convert.FromBase64String(
            senderKeysResult.Data!.SigningKeyEd25519);

        var ephemeralPublic = Convert.FromBase64String(envelope.EphemeralPublicKey);
        var nonce = Convert.FromBase64String(envelope.Nonce);
        var ciphertext = Convert.FromBase64String(envelope.Ciphertext);
        var signature = Convert.FromBase64String(envelope.Signature);

        var dataToVerify = BuildSignablePayload(
            envelope.MessageId, ephemeralPublic, nonce, ciphertext,
            envelope.SenderUsername, envelope.RecipientUsername, envelope.CreatedAt);

        var signatureValid = CryptoService.Verify(dataToVerify, signature, senderSigningPublic);
        if (!signatureValid)
            throw new InvalidOperationException("Signature verification failed!");

        var myIdentityPrivate = await _keyStorage.GetIdentityPrivateKeyAsync()
            ?? throw new InvalidOperationException("No identity key.");

        var messageKey = CryptoService.DeriveSharedKey(myIdentityPrivate, ephemeralPublic);
        var plaintextBytes = CryptoService.DecryptAesGcm(nonce, ciphertext, messageKey);
        var plaintext = Encoding.UTF8.GetString(plaintextBytes);

        return new DecryptedMessage
        {
            MessageId = envelope.MessageId,
            SenderUsername = envelope.SenderUsername,
            Plaintext = plaintext,
            EncryptedPreview = envelope.Ciphertext,
            CreatedAt = envelope.CreatedAt,
            ReceivedAt = DateTimeOffset.UtcNow,
            ExpiresAt = envelope.ExpiresAt,
            AttachmentRef = envelope.AttachmentRef
        };
    }

    private static byte[] BuildSignablePayload(
        Guid messageId,
        byte[] ephemeralPublic,
        byte[] nonce,
        byte[] ciphertext,
        string sender,
        string recipient,
        DateTimeOffset createdAt)
    {
        using var ms = new MemoryStream();
        ms.Write(messageId.ToByteArray());
        ms.Write(ephemeralPublic);
        ms.Write(nonce);
        ms.Write(ciphertext);
        ms.Write(Encoding.UTF8.GetBytes(sender));
        ms.WriteByte(0);
        ms.Write(Encoding.UTF8.GetBytes(recipient));
        ms.WriteByte(0);
        ms.Write(BitConverter.GetBytes(createdAt.ToUnixTimeMilliseconds()));
        return ms.ToArray();
    }

    private static byte[] BuildFileSignablePayload(
        Guid fileId,
        byte[] ephemeralPublic,
        byte[] nonce,
        byte[] ciphertext,
        string sender,
        string recipient,
        DateTimeOffset createdAt)
    {
        using var ms = new MemoryStream();
        ms.Write(fileId.ToByteArray());
        ms.Write(ephemeralPublic);
        ms.Write(nonce);
        ms.Write(ciphertext);
        ms.Write(Encoding.UTF8.GetBytes(sender));
        ms.WriteByte(0);
        ms.Write(Encoding.UTF8.GetBytes(recipient));
        ms.WriteByte(0);
        ms.Write(BitConverter.GetBytes(createdAt.ToUnixTimeMilliseconds()));
        return ms.ToArray();
    }

    private static string FormatSize(long bytes)
    {
        return bytes switch
        {
            < 1024 => $"{bytes} B",
            < 1024 * 1024 => $"{bytes / 1024.0:F1} KB",
            _ => $"{bytes / (1024.0 * 1024):F1} MB"
        };
    }

    /// <summary>
    /// Затваря текущата SignalR връзка, за да се отвори наново (напр. след
    /// смяна на username, когато имаме нов JWT с ново име).
    /// </summary>
    public async Task ResetConnectionAsync()
    {
        if (_hub is not null)
        {
            try { await _hub.DisposeAsync(); } catch { /* ignore */ }
            _hub = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_hub is not null)
        {
            await _hub.DisposeAsync();
            _hub = null;
        }
    }
}

// ============================================================
// RECORDS (всички ИЗВЪН ChatService класа)
// ============================================================

public sealed record SendResult
{
    public bool Success { get; init; }
    public Guid? MessageId { get; init; }
    public string? ErrorMessage { get; init; }

    public static SendResult Ok(Guid id) => new() { Success = true, MessageId = id };
    public static SendResult Fail(string error) => new() { Success = false, ErrorMessage = error };
}

public sealed record SendFileResult
{
    public bool Success { get; init; }
    public Guid? FileId { get; init; }
    public Guid? MessageId { get; init; }
    public string? ErrorMessage { get; init; }

    public static SendFileResult Ok(Guid fileId, Guid messageId)
        => new() { Success = true, FileId = fileId, MessageId = messageId };

    public static SendFileResult Fail(string error)
        => new() { Success = false, ErrorMessage = error };
}

public sealed record DownloadFileResult
{
    public bool Success { get; init; }
    public string? FileName { get; init; }
    public byte[]? FileBytes { get; init; }
    public SecureMessenger.Shared.FileSafety.FileAnalysisResult? Analysis { get; init; }
    public string? ErrorMessage { get; init; }

    public static DownloadFileResult Ok(string fileName, byte[] bytes, SecureMessenger.Shared.FileSafety.FileAnalysisResult analysis)
        => new() { Success = true, FileName = fileName, FileBytes = bytes, Analysis = analysis };

    public static DownloadFileResult Fail(string error)
        => new() { Success = false, ErrorMessage = error };
}

/// <summary>Известие за смяна на потребителско име (от сървъра по SignalR).</summary>
public sealed record RenameNotice
{
    public string OldUsername { get; init; } = "";
    public string NewUsername { get; init; } = "";
}

public sealed record DecryptedMessage
{
    public required Guid MessageId { get; init; }
    public required string SenderUsername { get; init; }
    public required string Plaintext { get; init; }
    public required string EncryptedPreview { get; init; }
    public required DateTimeOffset CreatedAt { get; init; }
    public required DateTimeOffset ReceivedAt { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }
    public FileAttachmentRef? AttachmentRef { get; init; }
}
public sealed record RecipientKeyResult
{
    public bool Success { get; init; }
    public byte[]? PublicKey { get; init; }
    public string? ErrorMessage { get; init; }

    public static RecipientKeyResult Ok(byte[] publicKey)
        => new() { Success = true, PublicKey = publicKey };

    public static RecipientKeyResult Fail(string error)
        => new() { Success = false, ErrorMessage = error };
}