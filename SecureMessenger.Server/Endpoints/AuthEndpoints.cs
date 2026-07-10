using SecureMessenger.Server.Services;
using Microsoft.AspNetCore.RateLimiting;
namespace SecureMessenger.Server.Endpoints;

/// <summary>
/// Endpoint-и за authentication — challenge-response през Ed25519 подписи + 2FA.
///
/// Поток:
///   POST /api/auth/challenge        → challenge
///   POST /api/auth/verify           → проверка на подписа → pre-auth токен (+ 2FA инфо)
///   2FA (избира се според хардуера на клиента):
///     POST /api/auth/2fa/fingerprint → завършва с пръстов отпечатък → JWT
///     POST /api/auth/2fa/email/send  → праща код на имейла
///     POST /api/auth/2fa/email/verify→ сверява кода → JWT
/// </summary>
public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/auth").WithTags("Auth").RequireRateLimiting("auth");

        // POST /api/auth/challenge
        group.MapPost("/challenge", async (
            ChallengeRequest request,
            AuthService authService,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.Username))
                return Results.BadRequest(new { error = "Username is required." });

            var result = await authService.CreateChallengeAsync(request.Username, ct);

            if (result is null)
                return Results.NotFound(new { error = "User not found." });

            return Results.Ok(new
            {
                challenge = result.Challenge,
                expiresAt = result.ExpiresAt
            });
        })
        .WithName("CreateLoginChallenge")
        .WithSummary("Request a login challenge for the given username");

        // POST /api/auth/verify
        // Стъпка 2 от login: клиентът праща подпис на challenge-а.
        // ВНИМАНИЕ: вече НЕ връща пълен JWT — връща pre-auth токен. Пълният
        // токен се издава едва след успешен втори фактор (2FA) по-долу.
        group.MapPost("/verify", async (
            VerifyRequest request,
            AuthService authService,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.Username) ||
                string.IsNullOrWhiteSpace(request.Challenge) ||
                string.IsNullOrWhiteSpace(request.Signature))
            {
                return Results.BadRequest(new { error = "Username, challenge and signature are required." });
            }

            var result = await authService.VerifyChallengeAsync(
                request.Username,
                request.Challenge,
                request.Signature,
                ct);

            if (!result.Success)
                return Results.Unauthorized();

            return Results.Ok(new
            {
                preAuthToken = result.PreAuthToken,
                emailAvailable = result.EmailAvailable,
                maskedEmail = result.MaskedEmail
            });
        })
        .WithName("VerifyLoginChallenge")
        .WithSummary("Verify the signed challenge; returns a pre-auth token requiring 2FA");

        // 2FA endpoint-ите са в отделна група с по-широк rate limit ("general"),
        // защото една 2FA сесия може да направи няколко заявки (изпрати код,
        // повторно изпращане, няколко опита за код) — строгият auth лимит (5/мин)
        // би заключил легитимни потребители. Brute force на самия код е спрян
        // отделно чрез брояча на опитите в EmailOtpChallenge.
        var twofa = app.MapGroup("/api/auth/2fa").WithTags("Auth").RequireRateLimiting("general");

        // POST /api/auth/2fa/fingerprint
        // Устройството има пръстов сензор; локалната биометрия е минала.
        twofa.MapPost("/fingerprint", async (
            FingerprintRequest request,
            AuthService authService,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.PreAuthToken))
                return Results.BadRequest(new { error = "Pre-auth token is required." });

            var result = await authService.CompleteFingerprintAsync(request.PreAuthToken, ct);

            if (!result.Success)
                return Results.Json(new { error = result.ErrorMessage }, statusCode: StatusCodes.Status401Unauthorized);

            return Results.Ok(new
            {
                token = result.Token,
                expiresInSeconds = (int)result.ExpiresIn!.Value.TotalSeconds
            });
        })
        .WithName("Complete2faFingerprint")
        .WithSummary("Complete login with the fingerprint second factor");

        // POST /api/auth/2fa/email/send
        // Няма пръстов сензор → праща 6-цифрен код на имейла.
        twofa.MapPost("/email/send", async (
            EmailOtpSendRequest request,
            AuthService authService,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.PreAuthToken))
                return Results.BadRequest(new { error = "Pre-auth token is required." });

            var result = await authService.SendEmailOtpAsync(request.PreAuthToken, ct);

            if (!result.Success)
                return Results.Json(new { error = result.ErrorMessage }, statusCode: StatusCodes.Status400BadRequest);

            return Results.Ok(new { maskedEmail = result.MaskedEmail });
        })
        .WithName("Send2faEmailOtp")
        .WithSummary("Send a one-time email code as the second factor");

        // POST /api/auth/2fa/email/verify
        // Сверява въведения код → пълен JWT.
        twofa.MapPost("/email/verify", async (
            EmailOtpVerifyRequest request,
            AuthService authService,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.PreAuthToken) ||
                string.IsNullOrWhiteSpace(request.Code))
            {
                return Results.BadRequest(new { error = "Pre-auth token and code are required." });
            }

            var result = await authService.VerifyEmailOtpAsync(request.PreAuthToken, request.Code, ct);

            if (!result.Success)
                return Results.Json(new { error = result.ErrorMessage }, statusCode: StatusCodes.Status401Unauthorized);

            return Results.Ok(new
            {
                token = result.Token,
                expiresInSeconds = (int)result.ExpiresIn!.Value.TotalSeconds
            });
        })
        .WithName("Verify2faEmailOtp")
        .WithSummary("Verify the one-time email code and receive a JWT token");

        // POST /api/auth/recover/start
        // Възстановяване от ново устройство: username + имейл → праща OTP.
        twofa.MapPost("/recover/start", async (
            RecoverStartRequest request,
            AuthService authService,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Email))
                return Results.BadRequest(new { error = "Username and email are required." });

            var result = await authService.StartRecoveryAsync(request.Username, request.Email, ct);

            if (!result.Success)
                return Results.Json(new { error = result.ErrorMessage }, statusCode: StatusCodes.Status400BadRequest);

            return Results.Ok(new
            {
                preAuthToken = result.PreAuthToken,
                maskedEmail = result.MaskedEmail
            });
        })
        .WithName("StartRecovery")
        .WithSummary("Begin account recovery from a new device (username + email)");

        // POST /api/auth/recover/verify
        // Сверява OTP → връща JWT + частните ключове за възстановяване.
        twofa.MapPost("/recover/verify", async (
            RecoverVerifyRequest request,
            AuthService authService,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.PreAuthToken) || string.IsNullOrWhiteSpace(request.Code))
                return Results.BadRequest(new { error = "Pre-auth token and code are required." });

            var result = await authService.VerifyRecoveryOtpAsync(request.PreAuthToken, request.Code, ct);

            if (!result.Success)
                return Results.Json(new { error = result.ErrorMessage }, statusCode: StatusCodes.Status401Unauthorized);

            return Results.Ok(new
            {
                token = result.Token,
                expiresInSeconds = (int)result.ExpiresIn!.Value.TotalSeconds,
                username = result.Username,
                identityPublic = result.IdentityPublic,
                identityPrivate = result.IdentityPrivate,
                signingPublic = result.SigningPublic,
                signingPrivate = result.SigningPrivate
            });
        })
        .WithName("VerifyRecovery")
        .WithSummary("Verify recovery code and receive JWT + restored keys");

        return app;
    }
}

public sealed record RecoverStartRequest
{
    public required string Username { get; init; }
    public required string Email { get; init; }
}

public sealed record RecoverVerifyRequest
{
    public required string PreAuthToken { get; init; }
    public required string Code { get; init; }
}

public sealed record ChallengeRequest
{
    public required string Username { get; init; }
}

public sealed record VerifyRequest
{
    public required string Username { get; init; }
    public required string Challenge { get; init; }
    public required string Signature { get; init; }
}

public sealed record FingerprintRequest
{
    public required string PreAuthToken { get; init; }
}

public sealed record EmailOtpSendRequest
{
    public required string PreAuthToken { get; init; }
}

public sealed record EmailOtpVerifyRequest
{
    public required string PreAuthToken { get; init; }
    public required string Code { get; init; }
}
