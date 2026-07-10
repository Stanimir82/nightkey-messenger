using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using SecureMessenger.Server.Data;
using SecureMessenger.Server.Endpoints;
using SecureMessenger.Server.Hubs;
using SecureMessenger.Server.Services;
using System.Text;
using Microsoft.AspNetCore.RateLimiting;

var builder = WebApplication.CreateBuilder(args);
// Увеличаваме request size limit за upload на encrypted attachments (до 32 MB)
builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = 32 * 1024 * 1024;
});
// Rate limiting — защита срещу brute force и DoS атаки
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    // Строг лимит за auth endpoints — защита срещу brute force на login
    options.AddFixedWindowLimiter("auth", limiterOptions =>
    {
        limiterOptions.PermitLimit = 5;
        limiterOptions.Window = TimeSpan.FromMinutes(1);
        limiterOptions.QueueProcessingOrder = System.Threading.RateLimiting.QueueProcessingOrder.OldestFirst;
        limiterOptions.QueueLimit = 0; // никаква опашка — веднага отказваме
    });

    // По-широк лимит за останалите endpoints
    options.AddFixedWindowLimiter("general", limiterOptions =>
    {
        limiterOptions.PermitLimit = 60;
        limiterOptions.Window = TimeSpan.FromMinutes(1);
        limiterOptions.QueueLimit = 0;
    });
});
// === Services ===
builder.Services.AddOpenApi();
builder.Services.AddSignalR();

// EF Core с PostgreSQL
builder.Services.AddDbContext<MessengerDbContext>(options =>
    options.UseNpgsql(
        builder.Configuration.GetConnectionString("DefaultConnection")));

// Application services
builder.Services.AddScoped<UserService>();
builder.Services.AddScoped<AuthService>();
builder.Services.AddScoped<AttachmentService>();

// Email sender за 2FA кодовете.
// Чете секцията "Smtp" от appsettings.json. Ако SMTP е напълно конфигуриран
// (host + user + password + from), праща истински имейли през SmtpEmailSender.
// Ако НЕ е (напр. още няма App Password), пада обратно към LoggingEmailSender,
// който записва кода в server log-а — така 2FA работи и преди да сложите creds.
builder.Services.Configure<SmtpOptions>(builder.Configuration.GetSection(SmtpOptions.SectionName));

var smtpOptions = builder.Configuration.GetSection(SmtpOptions.SectionName).Get<SmtpOptions>()
    ?? new SmtpOptions();

if (smtpOptions.IsConfigured)
{
    builder.Services.AddScoped<IEmailSender, SmtpEmailSender>();
}
else
{
    builder.Services.AddScoped<IEmailSender, LoggingEmailSender>();
}

// Защита на пакета с ключове за възстановяване (шифроване at-rest).
builder.Services.AddSingleton<RecoveryProtector>();

// JWT Authentication
var jwtSecret = builder.Configuration["Jwt:Secret"]
    ?? throw new InvalidOperationException("Jwt:Secret is not configured.");
var jwtIssuer = builder.Configuration["Jwt:Issuer"] ?? "SecureMessenger";
var jwtAudience = builder.Configuration["Jwt:Audience"] ?? "SecureMessenger";

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = jwtIssuer,
            ValidAudience = jwtAudience,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret)),
            ClockSkew = TimeSpan.FromSeconds(30)
        };

        // Позволява на SignalR да чете JWT от query string
        // (WebSocket не поддържа Authorization header в browser env)
        options.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                var accessToken = context.Request.Query["access_token"];
                var path = context.HttpContext.Request.Path;
                if (!string.IsNullOrEmpty(accessToken) &&
                    path.StartsWithSegments("/hubs/messages"))
                {
                    context.Token = accessToken;
                }
                return Task.CompletedTask;
            }
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

// === HTTP pipeline ===
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

// HTTPS redirection е изключен за момента — сървърът слуша само на HTTP в dev.
// За production: конфигурирай HTTPS port в launchSettings.json и върни този ред.
// app.UseHttpsRedirection();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

// === Endpoints ===
app.MapGet("/health", () => new
{
    status = "ok",
    service = "SecureMessenger.Server",
    timestamp = DateTimeOffset.UtcNow
});

app.MapGet("/api/me", (System.Security.Claims.ClaimsPrincipal user) => new
{
    userId = user.FindFirst(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Sub)?.Value,
    username = user.FindFirst(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.UniqueName)?.Value
})
.RequireAuthorization()
.WithSummary("Returns the authenticated user's info — requires JWT");

app.MapUserEndpoints();
app.MapAuthEndpoints();
app.MapAttachmentEndpoints();

// SignalR Hub
app.MapHub<MessageHub>("/hubs/messages");

app.Run();