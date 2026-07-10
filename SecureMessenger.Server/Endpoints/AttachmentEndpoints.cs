using SecureMessenger.Server.Services;
using SecureMessenger.Shared.Dtos;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace SecureMessenger.Server.Endpoints;

/// <summary>
/// Endpoint-и за качване и сваляне на encrypted file attachments.
/// 
/// Използваме отделни endpoint-и, не SignalR, защото:
/// - Файлове могат да бъдат до 20 MB (extreme за WebSocket frames)
/// - HTTP позволява streaming за големи файлове
/// - По-просто за debug
/// </summary>
public static class AttachmentEndpoints
{
    public static IEndpointRouteBuilder MapAttachmentEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/attachments")
            .RequireAuthorization()
            .WithTags("Attachments");

        // POST /api/attachments/upload — качва encrypted blob
        group.MapPost("/upload", async (
            EncryptedFileEnvelope envelope,
            AttachmentService service,
            ClaimsPrincipal user,
            CancellationToken ct) =>
        {
            var username = GetUsernameFromClaims(user);
            if (username is null)
                return Results.Unauthorized();

            var result = await service.UploadAsync(envelope, username, ct);

            if (!result.Success)
                return Results.BadRequest(new { error = result.ErrorMessage });

            return Results.Ok(new { fileId = result.FileId });
        })
        .WithName("UploadAttachment")
        .WithSummary("Upload an encrypted file blob")
        .DisableAntiforgery();

        // GET /api/attachments/{fileId} — сваля encrypted blob
        group.MapGet("/{fileId:guid}", async (
            Guid fileId,
            AttachmentService service,
            ClaimsPrincipal user,
            CancellationToken ct) =>
        {
            var username = GetUsernameFromClaims(user);
            if (username is null)
                return Results.Unauthorized();

            var result = await service.DownloadAsync(fileId, username, ct);

            if (!result.Success)
                return Results.NotFound(new { error = result.ErrorMessage });

            return Results.Ok(result.Envelope);
        })
        .WithName("DownloadAttachment")
        .WithSummary("Download an encrypted file blob (recipient only)");

        return app;
    }

    private static string? GetUsernameFromClaims(ClaimsPrincipal user)
    {
        return user.FindFirst(JwtRegisteredClaimNames.UniqueName)?.Value
            ?? user.FindFirst("unique_name")?.Value
            ?? user.FindFirst(ClaimTypes.Name)?.Value
            ?? user.Identity?.Name;
    }
}