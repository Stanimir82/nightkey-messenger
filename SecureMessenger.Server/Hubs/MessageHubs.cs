using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using SecureMessenger.Server.Data;
using SecureMessenger.Server.Models;
using SecureMessenger.Shared.Dtos;
using System.IdentityModel.Tokens.Jwt;

namespace SecureMessenger.Server.Hubs;

/// <summary>
/// SignalR Hub за real-time обмен на криптирани съобщения.
/// 
/// ВАЖНО: Сървърът маршрутизира EncryptedEnvelope обекти, без да вижда
/// plaintext-а. Той е "пощенски" сървър — приема пакети и ги предава.
/// 
/// Изисква JWT autentikация — само login-нати потребители могат да се свържат.
/// </summary>
[Authorize]
public class MessageHub : Hub
{
    private readonly MessengerDbContext _db;
    private readonly ILogger<MessageHub> _logger;

    /// <summary>
    /// Mapping от username към connection ID.
    /// Поддържа едновременни сесии — един username може да има множество connections.
    /// 
    /// Използваме static dictionary за demo простота. В production
    /// това би било в Redis или подобен distributed store за scaling.
    /// </summary>
    private static readonly Dictionary<string, HashSet<string>> UserConnections = new();
    private static readonly object ConnectionsLock = new();

    public MessageHub(MessengerDbContext db, ILogger<MessageHub> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <summary>
    /// Извиква се автоматично от SignalR когато клиент се свърже.
    /// </summary>
    public override async Task OnConnectedAsync()
    {
        // DEBUG: Логваме всички claims за да видим какво идва от JWT
        var allClaims = Context.User?.Claims?.Select(c => $"{c.Type}={c.Value}").ToList() ?? new();
        _logger.LogInformation("Hub OnConnectedAsync: claims={Claims}", string.Join(", ", allClaims));

        var username = GetCurrentUsername();
        if (username is null)
        {
            _logger.LogWarning("Hub OnConnectedAsync: username is null! Aborting connection {ConnectionId}",
                Context.ConnectionId);
            Context.Abort();
            return;
        }

        lock (ConnectionsLock)
        {
            if (!UserConnections.TryGetValue(username, out var connections))
            {
                connections = new HashSet<string>();
                UserConnections[username] = connections;
            }
            connections.Add(Context.ConnectionId);
        }

        _logger.LogInformation("User '{Username}' connected (connection {ConnectionId})",
            username, Context.ConnectionId);

        await DeliverPendingMessagesAsync(username);

        await base.OnConnectedAsync();
    }

    /// <summary>
    /// Извиква се автоматично когато клиент се disconnect-не.
    /// </summary>
    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        var username = GetCurrentUsername();
        if (username is not null)
        {
            lock (ConnectionsLock)
            {
                if (UserConnections.TryGetValue(username, out var connections))
                {
                    connections.Remove(Context.ConnectionId);
                    if (connections.Count == 0)
                        UserConnections.Remove(username);
                }
            }

            _logger.LogInformation("User '{Username}' disconnected", username);
        }

        await base.OnDisconnectedAsync(exception);
    }

    /// <summary>
    /// Hub method — извиква се от клиента когато иска да изпрати съобщение.
    /// Сигнатура (от клиента): connection.InvokeAsync("SendMessage", envelope);
    /// </summary>
    public async Task SendMessage(EncryptedEnvelope envelope)
    {
        var senderUsername = GetCurrentUsername();
        if (senderUsername is null)
            throw new HubException("Not authenticated.");

        // Проверка че подателят в envelope-а съвпада с authenticated user-а.
        // Това предотвратява spoofing — не можеш да пращаш съобщения "от името на" друг user.
        if (envelope.SenderUsername != senderUsername)
        {
            _logger.LogWarning("User '{User}' tried to send envelope claiming to be from '{Claimed}'",
                senderUsername, envelope.SenderUsername);
            throw new HubException("Sender mismatch.");
        }

        // Проверка че получателят съществува.
        var recipientExists = await _db.Users
            .AnyAsync(u => u.Username == envelope.RecipientUsername);
        if (!recipientExists)
            throw new HubException($"Recipient '{envelope.RecipientUsername}' not found.");

        // Self-destructing: ако съобщението вече е изтекло, отказваме
        if (envelope.ExpiresAt is { } expires && expires < DateTimeOffset.UtcNow)
        {
            _logger.LogWarning("Message {MessageId} from '{Sender}' already expired",
                envelope.MessageId, senderUsername);
            throw new HubException("Message already expired.");
        }

        // Проверка за duplicate (replay protection)
        var alreadyExists = await _db.Messages
            .AnyAsync(m => m.MessageId == envelope.MessageId);
        if (alreadyExists)
        {
            _logger.LogWarning("Duplicate message {MessageId} from '{Sender}'",
                envelope.MessageId, senderUsername);
            return; // Тих ignore — клиентът не трябва да знае дали е duplicate
        }

        // Записваме в базата
        var message = new Message
        {
            MessageId = envelope.MessageId,
            SenderUsername = envelope.SenderUsername,
            RecipientUsername = envelope.RecipientUsername,
            EphemeralPublicKey = envelope.EphemeralPublicKey,
            Nonce = envelope.Nonce,
            Ciphertext = envelope.Ciphertext,
            Signature = envelope.Signature,
            CreatedAt = envelope.CreatedAt,
            ReceivedAt = DateTimeOffset.UtcNow,
            ExpiresAt = envelope.ExpiresAt
        };

        _db.Messages.Add(message);
        await _db.SaveChangesAsync();

        _logger.LogInformation("Message {MessageId} from '{Sender}' to '{Recipient}' stored",
            envelope.MessageId, senderUsername, envelope.RecipientUsername);

        // Опитваме се да го доставим в реално време ако получателят е онлайн
        await TryDeliverToRecipientAsync(envelope, message);
    }

    /// <summary>
    /// Доставя envelope на получателя ако е онлайн.
    /// </summary>
    private async Task TryDeliverToRecipientAsync(EncryptedEnvelope envelope, Message dbMessage)
    {
        List<string> recipientConnections;
        lock (ConnectionsLock)
        {
            if (!UserConnections.TryGetValue(envelope.RecipientUsername, out var connections)
                || connections.Count == 0)
            {
                return;
            }
            // Изключваме connection-а на самия подател — той вече е добавил
            // съобщението локално в UI-то си и не трябва да го получи обратно.
            recipientConnections = connections
                .Where(connId => connId != Context.ConnectionId)
                .ToList();
        }

        if (recipientConnections.Count == 0)
            return;

        await Clients.Clients(recipientConnections).SendAsync("ReceiveMessage", envelope);

        dbMessage.DeliveredAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync();

        _logger.LogInformation("Message {MessageId} delivered to '{Recipient}' in real-time",
            envelope.MessageId, envelope.RecipientUsername);
    }

    /// <summary>
    /// При connect: проверява дали има недоставени съобщения и ги изпраща.
    /// </summary>
    private async Task DeliverPendingMessagesAsync(string username)
    {
        var now = DateTimeOffset.UtcNow;
        var pending = await _db.Messages
            .Where(m => m.RecipientUsername == username
            && m.DeliveredAt == null
            && (m.ExpiresAt == null || m.ExpiresAt > now))
            .OrderBy(m => m.ReceivedAt)
            .ToListAsync();

        if (pending.Count == 0)
            return;

        foreach (var msg in pending)
        {
            var envelope = new EncryptedEnvelope
            {
                MessageId = msg.MessageId,
                SenderUsername = msg.SenderUsername,
                RecipientUsername = msg.RecipientUsername,
                EphemeralPublicKey = msg.EphemeralPublicKey,
                Nonce = msg.Nonce,
                Ciphertext = msg.Ciphertext,
                Signature = msg.Signature,
                CreatedAt = msg.CreatedAt,
                ExpiresAt = msg.ExpiresAt
            };

            await Clients.Caller.SendAsync("ReceiveMessage", envelope);
            msg.DeliveredAt = DateTimeOffset.UtcNow;
        }

        await _db.SaveChangesAsync();
        _logger.LogInformation("Delivered {Count} pending messages to '{Username}'",
            pending.Count, username);
    }

    /// <summary>
    /// Извлича username от JWT claims на текущия connection.
    /// </summary>
    private string? GetCurrentUsername()
    {
        // Опитваме различни claim имена — JWT bearer middleware-ът на ASP.NET
        // понякога mapва claims с различни имена в SignalR контекст.
        return Context.User?.FindFirst(JwtRegisteredClaimNames.UniqueName)?.Value
            ?? Context.User?.FindFirst("unique_name")?.Value
            ?? Context.User?.FindFirst(System.Security.Claims.ClaimTypes.Name)?.Value
            ?? Context.User?.FindFirst("name")?.Value
            ?? Context.User?.Identity?.Name;
    }
}