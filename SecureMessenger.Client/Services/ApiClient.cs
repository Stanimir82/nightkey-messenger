using SecureMessenger.Shared.Dtos;
using System.Net.Http.Headers;
using System.Net.Http.Json;

namespace SecureMessenger.Client.Services;

/// <summary>
/// HTTP клиент към сървъра. Обвива всички API endpoints зад typed методи.
/// </summary>
public class ApiClient
{
    private readonly HttpClient _http;
    private readonly KeyStorageService _keyStorage;

    public ApiClient(HttpClient http, KeyStorageService keyStorage)
    {
        _http = http;
        _keyStorage = keyStorage;
    }

    // ============================================================
    // REGISTRATION
    // ============================================================

    /// <summary>
    /// Регистрира нов потребител на сървъра.
    /// </summary>
    public async Task<ApiResult<RegisterResponse>> RegisterAsync(
        UserRegistration request,
        CancellationToken ct = default)
    {
        try
        {
            var response = await _http.PostAsJsonAsync("/api/users/register", request, ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<RegisterResponse>(cancellationToken: ct);
                return ApiResult<RegisterResponse>.Ok(data!);
            }

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<RegisterResponse>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<RegisterResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    // ============================================================
    // LOGIN (challenge-response)
    // ============================================================

    /// <summary>
    /// Стъпка 1 от login: иска challenge от сървъра.
    /// </summary>
    public async Task<ApiResult<ChallengeResponse>> RequestChallengeAsync(
        string username,
        CancellationToken ct = default)
    {
        try
        {
            var response = await _http.PostAsJsonAsync(
                "/api/auth/challenge",
                new { username },
                ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<ChallengeResponse>(cancellationToken: ct);
                return ApiResult<ChallengeResponse>.Ok(data!);
            }

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<ChallengeResponse>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<ChallengeResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    /// <summary>
    /// Стъпка 2 от login: праща подписания challenge.
    /// ВНИМАНИЕ: вече НЕ връща JWT директно — връща pre-auth токен. Пълният
    /// JWT се получава едва след успешен втори фактор (2FA) по-долу.
    /// </summary>
    public async Task<ApiResult<PreAuthResponse>> VerifyChallengeAsync(
        string username,
        string challenge,
        string signatureBase64,
        CancellationToken ct = default)
    {
        try
        {
            var response = await _http.PostAsJsonAsync(
                "/api/auth/verify",
                new { username, challenge, signature = signatureBase64 },
                ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<PreAuthResponse>(cancellationToken: ct);
                return ApiResult<PreAuthResponse>.Ok(data!);
            }

            return ApiResult<PreAuthResponse>.Fail("Authentication failed.");
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<PreAuthResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    // ============================================================
    // 2FA (втори фактор)
    // ============================================================

    /// <summary>
    /// 2FA с пръстов отпечатък: локалната биометрия е минала → искаме пълния JWT.
    /// </summary>
    public async Task<ApiResult<TokenResponse>> CompleteFingerprintAsync(
        string preAuthToken,
        CancellationToken ct = default)
    {
        try
        {
            var response = await _http.PostAsJsonAsync(
                "/api/auth/2fa/fingerprint",
                new { preAuthToken },
                ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<TokenResponse>(cancellationToken: ct);
                return ApiResult<TokenResponse>.Ok(data!);
            }

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<TokenResponse>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<TokenResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    /// <summary>
    /// 2FA по имейл — стъпка 1: моли сървъра да прати 6-цифрен код.
    /// </summary>
    public async Task<ApiResult<SendOtpResponse>> SendEmailOtpAsync(
        string preAuthToken,
        CancellationToken ct = default)
    {
        try
        {
            var response = await _http.PostAsJsonAsync(
                "/api/auth/2fa/email/send",
                new { preAuthToken },
                ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<SendOtpResponse>(cancellationToken: ct);
                return ApiResult<SendOtpResponse>.Ok(data!);
            }

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<SendOtpResponse>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<SendOtpResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    /// <summary>
    /// 2FA по имейл — стъпка 2: праща въведения код → връща JWT при успех.
    /// </summary>
    public async Task<ApiResult<TokenResponse>> VerifyEmailOtpAsync(
        string preAuthToken,
        string code,
        CancellationToken ct = default)
    {
        try
        {
            var response = await _http.PostAsJsonAsync(
                "/api/auth/2fa/email/verify",
                new { preAuthToken, code },
                ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<TokenResponse>(cancellationToken: ct);
                return ApiResult<TokenResponse>.Ok(data!);
            }

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<TokenResponse>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<TokenResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    // ============================================================
    // ВЪЗСТАНОВЯВАНЕ НА ДОСТЪП (recovery)
    // ============================================================

    /// <summary>Recovery стъпка 1: username + имейл → праща OTP, връща pre-auth токен.</summary>
    public async Task<ApiResult<PreAuthResponse>> RecoverStartAsync(
        string username, string email, CancellationToken ct = default)
    {
        try
        {
            var response = await _http.PostAsJsonAsync(
                "/api/auth/2fa/recover/start",
                new { username, email },
                ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<PreAuthResponse>(cancellationToken: ct);
                return ApiResult<PreAuthResponse>.Ok(data!);
            }

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<PreAuthResponse>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<PreAuthResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    /// <summary>Recovery стъпка 2: код → JWT + възстановени ключове.</summary>
    public async Task<ApiResult<RecoveryResponse>> RecoverVerifyAsync(
        string preAuthToken, string code, CancellationToken ct = default)
    {
        try
        {
            var response = await _http.PostAsJsonAsync(
                "/api/auth/2fa/recover/verify",
                new { preAuthToken, code },
                ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<RecoveryResponse>(cancellationToken: ct);
                return ApiResult<RecoveryResponse>.Ok(data!);
            }

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<RecoveryResponse>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<RecoveryResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    // ============================================================
    // ПРОФИЛ (смяна на имейл / username)
    // ============================================================

    public async Task<ApiResult<bool>> UpdateEmailAsync(string email, CancellationToken ct = default)
    {
        try
        {
            var token = await _keyStorage.GetTokenAsync();
            if (string.IsNullOrEmpty(token))
                return ApiResult<bool>.Fail("Not authenticated.");

            var request = new HttpRequestMessage(HttpMethod.Put, "/api/users/me/email");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Content = JsonContent.Create(new { email });

            var response = await _http.SendAsync(request, ct);
            if (response.IsSuccessStatusCode)
                return ApiResult<bool>.Ok(true);

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<bool>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<bool>.Fail($"Network error: {ex.Message}");
        }
    }

    public async Task<ApiResult<UpdateUsernameResponse>> UpdateUsernameAsync(string username, CancellationToken ct = default)
    {
        try
        {
            var token = await _keyStorage.GetTokenAsync();
            if (string.IsNullOrEmpty(token))
                return ApiResult<UpdateUsernameResponse>.Fail("Not authenticated.");

            var request = new HttpRequestMessage(HttpMethod.Put, "/api/users/me/username");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Content = JsonContent.Create(new { username });

            var response = await _http.SendAsync(request, ct);
            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<UpdateUsernameResponse>(cancellationToken: ct);
                return ApiResult<UpdateUsernameResponse>.Ok(data!);
            }

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<UpdateUsernameResponse>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<UpdateUsernameResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    // ============================================================
    // PUBLIC KEYS
    // ============================================================

    /// <summary>
    /// Чете публичните ключове на потребител (за да можем да му пишем).
    /// </summary>
    public async Task<ApiResult<PublicKeyBundle>> GetPublicKeysAsync(
        string username,
        CancellationToken ct = default)
    {
        try
        {
            var response = await _http.GetAsync($"/api/users/{username}/public-keys", ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<PublicKeyBundle>(cancellationToken: ct);
                return ApiResult<PublicKeyBundle>.Ok(data!);
            }

            return ApiResult<PublicKeyBundle>.Fail("User not found.");
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<PublicKeyBundle>.Fail($"Network error: {ex.Message}");
        }
    }

    // ============================================================
    // AUTHENTICATED REQUESTS (with JWT)
    // ============================================================

    /// <summary>
    /// Тества, че запазеният JWT все още е валиден чрез /api/me.
    /// </summary>
    public async Task<ApiResult<MeResponse>> GetMeAsync(CancellationToken ct = default)
    {
        try
        {
            var token = await _keyStorage.GetTokenAsync();
            if (string.IsNullOrEmpty(token))
                return ApiResult<MeResponse>.Fail("Not authenticated.");

            var request = new HttpRequestMessage(HttpMethod.Get, "/api/me");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

            var response = await _http.SendAsync(request, ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<MeResponse>(cancellationToken: ct);
                return ApiResult<MeResponse>.Ok(data!);
            }

            return ApiResult<MeResponse>.Fail("Token invalid or expired.");
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<MeResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    // ============================================================
    // ATTACHMENTS
    // ============================================================

    /// <summary>
    /// Качва encrypted file blob към сървъра.
    /// </summary>
    public async Task<ApiResult<UploadAttachmentResponse>> UploadAttachmentAsync(
        EncryptedFileEnvelope envelope,
        CancellationToken ct = default)
    {
        try
        {
            var token = await _keyStorage.GetTokenAsync();
            if (string.IsNullOrEmpty(token))
                return ApiResult<UploadAttachmentResponse>.Fail("Not authenticated.");

            var request = new HttpRequestMessage(HttpMethod.Post, "/api/attachments/upload");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Content = JsonContent.Create(envelope);

            var response = await _http.SendAsync(request, ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<UploadAttachmentResponse>(cancellationToken: ct);
                return ApiResult<UploadAttachmentResponse>.Ok(data!);
            }

            var error = await TryReadErrorAsync(response, ct);
            return ApiResult<UploadAttachmentResponse>.Fail(error);
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<UploadAttachmentResponse>.Fail($"Network error: {ex.Message}");
        }
    }

    /// <summary>
    /// Сваля encrypted file blob от сървъра.
    /// </summary>
    public async Task<ApiResult<EncryptedFileEnvelope>> DownloadAttachmentAsync(
        Guid fileId,
        CancellationToken ct = default)
    {
        try
        {
            var token = await _keyStorage.GetTokenAsync();
            if (string.IsNullOrEmpty(token))
                return ApiResult<EncryptedFileEnvelope>.Fail("Not authenticated.");

            var request = new HttpRequestMessage(HttpMethod.Get, $"/api/attachments/{fileId}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

            var response = await _http.SendAsync(request, ct);

            if (response.IsSuccessStatusCode)
            {
                var data = await response.Content.ReadFromJsonAsync<EncryptedFileEnvelope>(cancellationToken: ct);
                return ApiResult<EncryptedFileEnvelope>.Ok(data!);
            }

            return ApiResult<EncryptedFileEnvelope>.Fail("File not found or access denied.");
        }
        catch (HttpRequestException ex)
        {
            return ApiResult<EncryptedFileEnvelope>.Fail($"Network error: {ex.Message}");
        }
    }

    // ============================================================
    // HELPERS
    // ============================================================

    private static async Task<string> TryReadErrorAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            var error = await response.Content.ReadFromJsonAsync<ErrorResponse>(cancellationToken: ct);
            return error?.Error ?? $"HTTP {(int)response.StatusCode}";
        }
        catch
        {
            return $"HTTP {(int)response.StatusCode}";
        }
    }
}

// ============================================================
// RESPONSE DTOs
// ============================================================

public sealed record RegisterResponse
{
    public int UserId { get; init; }
    public string Username { get; init; } = "";
    public DateTimeOffset RegisteredAt { get; init; }
}

public sealed record ChallengeResponse
{
    public string Challenge { get; init; } = "";
    public DateTimeOffset ExpiresAt { get; init; }
}

public sealed record TokenResponse
{
    public string Token { get; init; } = "";
    public int ExpiresInSeconds { get; init; }
}

/// <summary>Отговор след проверка на подписа — pre-auth токен + инфо за 2FA.</summary>
public sealed record PreAuthResponse
{
    public string PreAuthToken { get; init; } = "";
    public bool EmailAvailable { get; init; }
    public string? MaskedEmail { get; init; }
}

/// <summary>Отговор след изпращане на имейл код.</summary>
public sealed record SendOtpResponse
{
    public string? MaskedEmail { get; init; }
}

/// <summary>Отговор след смяна на username — нов JWT.</summary>
public sealed record UpdateUsernameResponse
{
    public string Token { get; init; } = "";
    public int ExpiresInSeconds { get; init; }
    public string Username { get; init; } = "";
}

/// <summary>Отговор от възстановяване — JWT + възстановените ключове.</summary>
public sealed record RecoveryResponse
{
    public string Token { get; init; } = "";
    public int ExpiresInSeconds { get; init; }
    public string Username { get; init; } = "";
    public string IdentityPublic { get; init; } = "";
    public string IdentityPrivate { get; init; } = "";
    public string SigningPublic { get; init; } = "";
    public string SigningPrivate { get; init; } = "";
}

public sealed record MeResponse
{
    public string? UserId { get; init; }
    public string? Username { get; init; }
}

public sealed record UploadAttachmentResponse
{
    public Guid FileId { get; init; }
}

public sealed record ErrorResponse
{
    public string? Error { get; init; }
}

// ============================================================
// API RESULT
// ============================================================

/// <summary>
/// Generic wrapper за API резултати — успех с данни или провал със съобщение.
/// </summary>
public sealed record ApiResult<T>
{
    public bool Success { get; init; }
    public T? Data { get; init; }
    public string? ErrorMessage { get; init; }

    public static ApiResult<T> Ok(T data) => new() { Success = true, Data = data };
    public static ApiResult<T> Fail(string error) => new() { Success = false, ErrorMessage = error };
}