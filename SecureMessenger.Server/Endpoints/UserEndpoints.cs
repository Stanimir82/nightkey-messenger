using SecureMessenger.Server.Services;
using SecureMessenger.Server.Data;
using SecureMessenger.Server.Hubs;
using SecureMessenger.Shared.Dtos;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;

namespace SecureMessenger.Server.Endpoints;

/// <summary>
/// Endpoint-и свързани с потребителските операции — регистрация, четене на ключове.
/// Минимални API endpoints (а не Controllers) за по-четим и компактен код.
/// </summary>
public static class UserEndpoints
{
    /// <summary>
    /// Регистрира всички /api/users/* endpoints в HTTP pipeline-а.
    /// </summary>
    public static IEndpointRouteBuilder MapUserEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/users").WithTags("Users");

        // POST /api/users/register
        group.MapPost("/register", async (
            UserRegistration request,
            UserService userService,
            CancellationToken ct) =>
        {
            var result = await userService.RegisterAsync(request, ct);

            if (!result.Success)
                return Results.BadRequest(new { error = result.ErrorMessage });

            return Results.Created($"/api/users/{result.Username}", new
            {
                userId = result.UserId,
                username = result.Username,
                registeredAt = result.RegisteredAt
            });
        })
        .WithName("RegisterUser")
        .WithSummary("Register a new user with their public keys");

        // PUT /api/users/me/email — смяна на имейл (изисква вход)
        group.MapPut("/me/email", async (
            UpdateEmailRequest request,
            ClaimsPrincipal principal,
            UserService userService,
            CancellationToken ct) =>
        {
            var username = GetUsername(principal);
            if (username is null)
                return Results.Unauthorized();

            var result = await userService.UpdateEmailAsync(username, request.Email, ct);
            return result.Success
                ? Results.Ok(new { ok = true })
                : Results.BadRequest(new { error = result.ErrorMessage });
        })
        .RequireAuthorization()
        .WithName("UpdateEmail")
        .WithSummary("Change the authenticated user's email");

        // PUT /api/users/me/username — смяна на username (изисква вход) → нов JWT
        group.MapPut("/me/username", async (
            UpdateUsernameRequest request,
            ClaimsPrincipal principal,
            UserService userService,
            AuthService authService,
            MessengerDbContext db,
            IHubContext<MessageHub> hub,
            CancellationToken ct) =>
        {
            var username = GetUsername(principal);
            if (username is null)
                return Results.Unauthorized();

            var result = await userService.UpdateUsernameAsync(username, request.Username, ct);
            if (!result.Success)
                return Results.BadRequest(new { error = result.ErrorMessage });

            var newName = request.Username.Trim();
            var user = await db.Users.FirstOrDefaultAsync(u => u.Username == newName, ct);
            if (user is null)
                return Results.BadRequest(new { error = "User not found after rename." });

            // Известяваме всички свързани клиенти, за да обновят локалната си
            // история (старо име → ново), вместо да правят нов разговор.
            await hub.Clients.All.SendAsync("UserRenamed",
                new { OldUsername = username, NewUsername = user.Username }, ct);

            // Текущият JWT е за старото име → издаваме нов.
            var token = authService.CreateAccessToken(user);
            return Results.Ok(new
            {
                token,
                expiresInSeconds = AuthService.TokenLifetimeSeconds,
                username = user.Username
            });
        })
        .RequireAuthorization()
        .WithName("UpdateUsername")
        .WithSummary("Change the authenticated user's username and receive a new token");

        // GET /api/users/{username}/public-keys
        group.MapGet("/{username}/public-keys", async (
            string username,
            UserService userService,
            CancellationToken ct) =>
        {
            var bundle = await userService.GetPublicKeysAsync(username, ct);

            if (bundle is null)
                return Results.NotFound(new { error = $"User '{username}' not found." });

            return Results.Ok(bundle);
        })
        .WithName("GetUserPublicKeys")
        .WithSummary("Retrieve public keys of a user (for encrypting messages to them)");

        return app;
    }

    /// <summary>Извлича username от JWT claims (mapнатите имена варират).</summary>
    private static string? GetUsername(ClaimsPrincipal principal)
        => principal.Identity?.Name
           ?? principal.FindFirst("unique_name")?.Value
           ?? principal.FindFirst(ClaimTypes.Name)?.Value;
}

public sealed record UpdateEmailRequest
{
    public required string Email { get; init; }
}

public sealed record UpdateUsernameRequest
{
    public required string Username { get; init; }
}