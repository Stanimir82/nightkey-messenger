using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SecureMessenger.Client.Services;
using System.Collections.ObjectModel;
using CommunityToolkit.Maui.Storage;

namespace SecureMessenger.Client.ViewModels;

/// <summary>
/// Логика за чат страницата — изпращане и получаване на съобщения.
/// </summary>
public partial class ChatViewModel : ObservableObject
{
    private readonly ChatService _chat;
    private readonly KeyStorageService _keyStorage;
    private readonly ChatHistoryService _history;

    /// <summary>Контактът, чиято история е заредена в момента в Messages.</summary>
    private string _loadedContact = "";

    public ChatViewModel(ChatService chat, KeyStorageService keyStorage, ChatHistoryService history)
    {
        _chat = chat;
        _keyStorage = keyStorage;
        _history = history;

        _chat.MessageReceived += OnMessageReceived;
        _chat.ConnectionStateChanged += OnConnectionStateChanged;
        _chat.UserRenamed += OnUserRenamed;
    }

    private void OnUserRenamed(object? sender, RenameNotice notice)
    {
        MainThread.BeginInvokeOnMainThread(async () =>
        {
            await _history.RenameContactAsync(notice.OldUsername, notice.NewUsername);
            RebuildConversations();

            // Ако точно този разговор е отворен — презареди го под новото име.
            if (string.Equals(_loadedContact, notice.OldUsername, StringComparison.OrdinalIgnoreCase))
                await SetActiveContactAsync(notice.NewUsername);
        });
    }

    /// <summary>Списък с разговори (хора, с които сте говорили) — за сайдбара.</summary>
    public ObservableCollection<ConversationSummary> Conversations { get; } = new();

    [ObservableProperty]
    private string myUsername = "";

    [ObservableProperty]
    private string recipientUsername = "";

    [ObservableProperty]
    private string messageText = "";

    [ObservableProperty]
    private string connectionStatus = "Disconnected";

    [ObservableProperty]
    private string statusMessage = "";

    [ObservableProperty]
    private bool isError;

    [ObservableProperty]
    private bool isConnected;

    /// <summary>
    /// Има ли отворен разговор. Докато е false, дясната част показва
    /// "изберете разговор", а не празна нишка — само списъкът с хора отляво.
    /// </summary>
    [ObservableProperty]
    private bool isConversationActive;

    /// <summary>
    /// Опции за самоунищожаване на съобщенията — потребителят избира преди изпращане.
    /// </summary>
    public List<TtlOption> TtlOptions { get; } = new()
    {
        new TtlOption { Label = "Без срок", Duration = null },
        new TtlOption { Label = "10 секунди", Duration = TimeSpan.FromSeconds(10) },
        new TtlOption { Label = "1 минута", Duration = TimeSpan.FromMinutes(1) },
        new TtlOption { Label = "5 минути", Duration = TimeSpan.FromMinutes(5) },
        new TtlOption { Label = "1 час", Duration = TimeSpan.FromHours(1) },
        new TtlOption { Label = "1 ден", Duration = TimeSpan.FromDays(1) },
    };

    [ObservableProperty]
    private TtlOption selectedTtl = new() { Label = "Без срок", Duration = null };

    public ObservableCollection<ChatMessage> Messages { get; } = new();

    /// <summary>
    /// Извиква се когато страницата се отвори.
    /// </summary>
    public async Task LoadAsync()
    {
        var username = await _keyStorage.GetUsernameAsync();
        var profile = Environment.GetEnvironmentVariable("SECUREMSG_PROFILE") ?? "default";
        MyUsername = username is not null
            ? $"{username} (profile: {profile})"
            : $"(непознат, profile: {profile})";

        if (!_chat.IsConnected)
        {
            ConnectionStatus = "Свързване...";
            var connected = await _chat.ConnectAsync();
            IsConnected = connected;
        }
        else
        {
            IsConnected = true;
            ConnectionStatus = "Свързан";
        }

        // Зареждаме списъка с разговори от локалната история.
        await _history.EnsureLoadedAsync();
        RebuildConversations();
    }

    /// <summary>Презарежда сайдбара от запазената история.</summary>
    private void RebuildConversations()
    {
        Conversations.Clear();
        foreach (var conv in _history.GetConversations())
        {
            Conversations.Add(new ConversationSummary
            {
                Contact = conv.Contact,
                LastPreview = Preview(conv.Last.Text),
                LastTime = FormatTime(conv.Last.Timestamp)
            });
        }
    }

    /// <summary>Избор на разговор от сайдбара → зарежда историята му.</summary>
    [RelayCommand]
    private async Task SelectConversationAsync(ConversationSummary? summary)
    {
        if (summary is null) return;
        await SetActiveContactAsync(summary.Contact);
    }

    /// <summary>
    /// Прави даден контакт активен: задава получателя и зарежда запазените
    /// (нормални) съобщения с него в Messages.
    /// </summary>
    /// <summary>Започва нов разговор (празна нишка, фокус върху полето „До“).</summary>
    [RelayCommand]
    private void StartNewConversation()
    {
        _loadedContact = "";
        RecipientUsername = "";
        Messages.Clear();
        IsConversationActive = true;
    }

    private async Task SetActiveContactAsync(string contact)
    {
        await _history.EnsureLoadedAsync();
        _loadedContact = contact;
        RecipientUsername = contact;
        IsConversationActive = true;
        Messages.Clear();

        foreach (var m in _history.GetMessages(contact))
        {
            var chatMsg = new ChatMessage
            {
                IsOutgoing = m.IsOutgoing,
                SenderUsername = m.SenderUsername,
                Plaintext = m.Text,
                EncryptedPreview = m.EncryptedPreview,
                // Изходящите са ваши → показват се като текст.
                // Входящите се показват пак като "шифровано (натисни за дешифроване)".
                // Стари записи без preview (отпреди тази корекция) се показват като текст.
                IsRevealed = m.IsOutgoing || string.IsNullOrEmpty(m.EncryptedPreview),
                Timestamp = m.Timestamp,
                ExpiresAt = null
            };
            chatMsg.Initialize();
            Messages.Add(chatMsg);
        }
    }

    /// <summary>Обновява (или добавя) ред в сайдбара и го мести най-горе.</summary>
    private void UpdateConversation(string contact, string preview, DateTimeOffset time)
    {
        var existing = Conversations.FirstOrDefault(c => string.Equals(c.Contact, contact, StringComparison.OrdinalIgnoreCase));
        if (existing is null)
        {
            Conversations.Insert(0, new ConversationSummary
            {
                Contact = contact,
                LastPreview = preview,
                LastTime = FormatTime(time)
            });
        }
        else
        {
            existing.LastPreview = preview;
            existing.LastTime = FormatTime(time);
            var idx = Conversations.IndexOf(existing);
            if (idx > 0) Conversations.Move(idx, 0);
        }
    }

    private static string Preview(string text)
        => text.Length > 38 ? text[..38] + "…" : text;

    private static string FormatTime(DateTimeOffset t)
        => t.ToLocalTime().ToString("HH:mm");

    [RelayCommand]
    private async Task SendAsync()
    {
        if (string.IsNullOrWhiteSpace(RecipientUsername))
        {
            SetError("Въведи получател.");
            return;
        }

        if (string.IsNullOrWhiteSpace(MessageText))
        {
            SetError("Не може да изпратиш празно съобщение.");
            return;
        }

        if (!_chat.IsConnected)
        {
            SetError("Не си свързан със сървъра.");
            return;
        }

        // Ако пишем на нов/друг контакт — направи го активен (зарежда историята му).
        if (!string.Equals(RecipientUsername, _loadedContact, StringComparison.OrdinalIgnoreCase))
            await SetActiveContactAsync(RecipientUsername);

        var textToSend = MessageText;
        MessageText = "";
        IsError = false;
        StatusMessage = "Шифроване и изпращане...";

        var result = await _chat.SendMessageAsync(RecipientUsername, textToSend, SelectedTtl.Duration);

        if (result.Success)
        {
            var expiresAt = SelectedTtl.Duration.HasValue
                ? DateTimeOffset.UtcNow.Add(SelectedTtl.Duration.Value)
                : (DateTimeOffset?)null;

            var msg = new ChatMessage
            {
                IsOutgoing = true,
                SenderUsername = MyUsername,
                Plaintext = textToSend,
                EncryptedPreview = "(шифровано и изпратено)",
                IsRevealed = true,
                Timestamp = DateTimeOffset.UtcNow,
                ExpiresAt = expiresAt
            };
            msg.Initialize();
            Messages.Add(msg);
            StartExpirationTimer(msg);

            // Запазваме в историята само нормалните (без срок) съобщения.
            if (SelectedTtl.Duration is null)
            {
                await _history.AppendAsync(RecipientUsername, new StoredMessage
                {
                    IsOutgoing = true,
                    SenderUsername = MyUsername,
                    Text = textToSend,
                    Timestamp = msg.Timestamp
                });
            }
            UpdateConversation(
                RecipientUsername,
                SelectedTtl.Duration is null ? Preview(textToSend) : "🔥 самоунищожаващо се съобщение",
                msg.Timestamp);

            StatusMessage = SelectedTtl.Duration.HasValue
                ? $"Изпратено. Самоунищожава се след {SelectedTtl.Label.ToLower()}."
                : "Изпратено.";
        }
        else
        {
            SetError($"Грешка: {result.ErrorMessage}");
            MessageText = textToSend;
        }
    }

    /// <summary>
    /// Команда за прикачване и изпращане на файл.
    /// </summary>
    [RelayCommand]
    private async Task AttachFileAsync()
    {
        if (string.IsNullOrWhiteSpace(RecipientUsername))
        {
            SetError("Първо въведи получател.");
            return;
        }

        if (!_chat.IsConnected)
        {
            SetError("Не си свързан със сървъра.");
            return;
        }

        if (!string.Equals(RecipientUsername, _loadedContact, StringComparison.OrdinalIgnoreCase))
            await SetActiveContactAsync(RecipientUsername);

        try
        {
            var fileResult = await FilePicker.Default.PickAsync();
            if (fileResult is null)
                return;

            using var stream = await fileResult.OpenReadAsync();
            using var ms = new MemoryStream();
            await stream.CopyToAsync(ms);
            var fileBytes = ms.ToArray();

            if (fileBytes.Length > 20 * 1024 * 1024)
            {
                SetError($"Файлът е твърде голям ({fileBytes.Length / (1024.0 * 1024):F1} MB). Максимум 20 MB.");
                return;
            }

            IsError = false;
            StatusMessage = $"Шифроване и изпращане на {fileResult.FileName}...";

            var result = await _chat.SendFileAsync(
                RecipientUsername,
                fileResult.FileName,
                fileBytes,
                fileResult.ContentType,
                SelectedTtl.Duration);

            if (result.Success)
            {
                var notificationMsg = new ChatMessage
                {
                    IsOutgoing = true,
                    SenderUsername = MyUsername,
                    Plaintext = $"📎 Файл: {fileResult.FileName} ({FormatFileSize(fileBytes.Length)})",
                    EncryptedPreview = "(файл изпратен)",
                    IsRevealed = true,
                    Timestamp = DateTimeOffset.UtcNow,
                    ExpiresAt = SelectedTtl.Duration.HasValue
                        ? DateTimeOffset.UtcNow.Add(SelectedTtl.Duration.Value)
                        : (DateTimeOffset?)null
                };
                notificationMsg.Initialize();
                Messages.Add(notificationMsg);
                StartExpirationTimer(notificationMsg);

                if (SelectedTtl.Duration is null)
                {
                    await _history.AppendAsync(RecipientUsername, new StoredMessage
                    {
                        IsOutgoing = true,
                        SenderUsername = MyUsername,
                        Text = $"📎 Файл: {fileResult.FileName}",
                        Timestamp = notificationMsg.Timestamp
                    });
                }
                UpdateConversation(
                    RecipientUsername,
                    SelectedTtl.Duration is null ? Preview($"📎 {fileResult.FileName}") : "🔥 файл (самоунищожаващ се)",
                    notificationMsg.Timestamp);

                StatusMessage = $"Файл изпратен ({FormatFileSize(fileBytes.Length)}).";
            }
            else
            {
                SetError($"Грешка: {result.ErrorMessage}");
            }
        }
        catch (Exception ex)
        {
            SetError($"Грешка при качване: {ex.Message}");
        }
    }

    private static string FormatFileSize(long bytes)
    {
        return bytes switch
        {
            < 1024 => $"{bytes} B",
            < 1024 * 1024 => $"{bytes / 1024.0:F1} KB",
            _ => $"{bytes / (1024.0 * 1024):F1} MB"
        };
    }

    /// <summary>
    /// Команда за "разкриване" на шифровано съобщение (UI ефект).
    /// </summary>
    [RelayCommand]
    private async Task RevealMessageAsync(ChatMessage msg)
    {
        if (msg.IsRevealed) return;
        await msg.RevealWithAnimationAsync();
    }

    /// <summary>
    /// Сваля прикачен файл, прави safety анализ и предлага save към диск.
    /// </summary>
    [RelayCommand]
    private async Task DownloadAttachmentAsync(ChatMessage msg)
    {
        if (msg.AttachmentRef is null)
            return;

        StatusMessage = "Сваляне и дешифроване на файла...";
        IsError = false;

        var result = await _chat.DownloadFileAsync(msg.AttachmentRef.FileId);

        if (!result.Success)
        {
            SetError($"Грешка: {result.ErrorMessage}");
            return;
        }

        var fileName = result.FileName!;
        var fileBytes = result.FileBytes!;
        var analysis = result.Analysis!;

        var page = Application.Current?.Windows?.FirstOrDefault()?.Page;
        if (page is null) return;

        var riskEmoji = analysis.Risk switch
        {
            SecureMessenger.Shared.FileSafety.RiskLevel.Safe => "✅",
            SecureMessenger.Shared.FileSafety.RiskLevel.Caution => "⚠️",
            SecureMessenger.Shared.FileSafety.RiskLevel.Suspicious => "🟠",
            SecureMessenger.Shared.FileSafety.RiskLevel.Dangerous => "🔴",
            _ => "❓"
        };

        var summary = new System.Text.StringBuilder();
        summary.AppendLine($"{riskEmoji} Файл: {fileName}");
        summary.AppendLine($"Тип: {analysis.DetectedType}");
        summary.AppendLine($"Размер: {analysis.SizeFormatted}");
        summary.AppendLine($"SHA-256: {analysis.Sha256Hash[..16]}...");
        summary.AppendLine($"Ниво на риск: {analysis.Risk}");

        if (analysis.Warnings.Count > 0)
        {
            summary.AppendLine();
            summary.AppendLine("⚠️ ПРЕДУПРЕЖДЕНИЯ:");
            foreach (var warning in analysis.Warnings)
                summary.AppendLine($"  • {warning}");
        }

        if (analysis.InfoFacts.Count > 0)
        {
            summary.AppendLine();
            summary.AppendLine("ℹ️ Информация:");
            foreach (var fact in analysis.InfoFacts)
                summary.AppendLine($"  • {fact}");
        }

        var save = await page.DisplayAlert(
            "Анализ на файл",
            summary.ToString() + "\n\nЖелаете ли да го запазите?",
            "Запази", "Отказ");

        if (!save)
        {
            StatusMessage = "Файлът беше отказан.";
            return;
        }

        try
        {
            using var stream = new MemoryStream(fileBytes);
            var saveResult = await FileSaver.Default.SaveAsync(fileName, stream, CancellationToken.None);

            if (saveResult.IsSuccessful)
            {
                StatusMessage = $"Файлът е запазен: {saveResult.FilePath}";
            }
            else
            {
                SetError($"Грешка при запазване: {saveResult.Exception?.Message ?? "неизвестна"}");
            }
        }
        catch (Exception ex)
        {
            SetError($"Грешка: {ex.Message}");
        }
    }

    /// <summary>
    /// Показва Safety Number за проверка срещу MITM атака.
    /// Числата трябва да бъдат сравнени с получателя по доверен канал
    /// (телефонно обаждане, среща лично) за да се потвърди че няма атакуващ.
    /// </summary>
    [RelayCommand]
    private async Task ShowSafetyNumberAsync()
    {
        if (string.IsNullOrWhiteSpace(RecipientUsername))
        {
            SetError("Първо въведи получател.");
            return;
        }

        StatusMessage = "Изчисляване на safety number...";
        IsError = false;

        try
        {
            // Извличаме нашия публичен X25519 ключ
            var myIdentityPublic = await _keyStorage.GetIdentityPublicKeyAsync();
            if (myIdentityPublic is null)
            {
                SetError("Няма локален публичен ключ.");
                return;
            }

            // Извличаме публичния ключ на получателя от сървъра
            var recipientKeysResult = await _chat.GetRecipientPublicKeyAsync(RecipientUsername);
            if (!recipientKeysResult.Success)
            {
                SetError($"Грешка: {recipientKeysResult.ErrorMessage}");
                return;
            }
            var theirIdentityPublic = recipientKeysResult.PublicKey!;

            // Изчисляваме safety number
            var safetyNumber = SecureMessenger.Shared.Crypto.CryptoService
                .ComputeSafetyNumber(myIdentityPublic, theirIdentityPublic);

            var page = Application.Current?.Windows?.FirstOrDefault()?.Page;
            if (page is null) return;

            var message = new System.Text.StringBuilder();
            message.AppendLine($"🔒 Safety Number за чата с {RecipientUsername}:");
            message.AppendLine();
            message.AppendLine(safetyNumber);
            message.AppendLine();
            message.AppendLine("Сравнете това число с числото което вижда другата страна.");
            message.AppendLine();
            message.AppendLine("Ако числата СЪВПАДАТ — връзката е безопасна, без MITM.");
            message.AppendLine("Ако се РАЗЛИЧАВАТ — има атакуващ по средата!");
            message.AppendLine();
            message.AppendLine("Сравнението трябва да става по доверен канал:");
            message.AppendLine("телефонно обаждане, среща лично, видео разговор.");

            await page.DisplayAlert("Safety Number (защита от MITM)", message.ToString(), "OK");
            StatusMessage = "";
        }
        catch (Exception ex)
        {
            SetError($"Грешка: {ex.Message}");
        }
    }

    private void OnMessageReceived(object? sender, DecryptedMessage msg)
    {
        MainThread.BeginInvokeOnMainThread(async () =>
        {
            var senderName = msg.SenderUsername;

            // На живо в нишката — само ако е от активния в момента разговор.
            if (string.Equals(senderName, _loadedContact, StringComparison.OrdinalIgnoreCase))
            {
                var chatMsg = new ChatMessage
                {
                    IsOutgoing = false,
                    SenderUsername = senderName,
                    Plaintext = msg.Plaintext,
                    EncryptedPreview = msg.EncryptedPreview,
                    IsRevealed = false,
                    Timestamp = msg.ReceivedAt,
                    ExpiresAt = msg.ExpiresAt,
                    AttachmentRef = msg.AttachmentRef
                };
                chatMsg.Initialize();
                Messages.Add(chatMsg);
                StartExpirationTimer(chatMsg);
            }

            // В историята пазим само нормалните (без срок) съобщения.
            if (msg.ExpiresAt is null)
            {
                await _history.AppendAsync(senderName, new StoredMessage
                {
                    IsOutgoing = false,
                    SenderUsername = senderName,
                    Text = msg.Plaintext,
                    EncryptedPreview = msg.EncryptedPreview,
                    Timestamp = msg.ReceivedAt
                });
            }

            UpdateConversation(
                senderName,
                msg.ExpiresAt is null ? Preview(msg.Plaintext) : "🔥 самоунищожаващо се съобщение",
                msg.ReceivedAt);
        });
    }

    private void OnConnectionStateChanged(object? sender, string state)
    {
        MainThread.BeginInvokeOnMainThread(() =>
        {
            ConnectionStatus = state;
            IsConnected = _chat.IsConnected;
        });
    }

    private void SetError(string msg)
    {
        StatusMessage = msg;
        IsError = true;
    }

    /// <summary>
    /// Изход — изтрива само JWT токена (ключовете остават), за да поиска
    /// следващото стартиране нов login. Изчиства и съобщенията от паметта.
    /// </summary>
    public void Logout()
    {
        _keyStorage.RemoveToken();
        _keyStorage.SetAutoLoginSuppressed(true); // изричен изход → не влизай автоматично
        Messages.Clear();
        Conversations.Clear();
        _loadedContact = "";
        IsConversationActive = false;
    }

    /// <summary>
    /// Стартира таймер за самоунищожаване на съобщение, ако има ExpiresAt.
    /// </summary>
    private void StartExpirationTimer(ChatMessage msg)
    {
        if (msg.ExpiresAt is null)
            return;

        var remaining = msg.ExpiresAt.Value - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero)
        {
            Messages.Remove(msg);
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(remaining);
                MainThread.BeginInvokeOnMainThread(() =>
                {
                    Messages.Remove(msg);
                });
            }
            catch
            {
                // Тих fail при cancel/dispose
            }
        });
    }
}

/// <summary>
/// Едно съобщение в UI чата.
/// </summary>
public partial class ChatMessage : ObservableObject
{
    private static readonly char[] ScrambleChars =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*+=?".ToCharArray();
    private static readonly Random Rng = Random.Shared;

    public required bool IsOutgoing { get; init; }
    public required string SenderUsername { get; init; }
    public required string Plaintext { get; init; }
    public required string EncryptedPreview { get; init; }
    public required DateTimeOffset Timestamp { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }
    public SecureMessenger.Shared.Dtos.FileAttachmentRef? AttachmentRef { get; init; }
    public bool HasAttachment => AttachmentRef is not null;

    /// <summary>Има ли срок за самоунищожаване (за amber TTL чипа).</summary>
    public bool HasTtl => ExpiresAt is not null;

    /// <summary>Покажи "шифрования" вид (входящо и още неразкрито).</summary>
    public bool ShowEncrypted => !IsOutgoing && !IsRevealed;

    /// <summary>Покажи обикновен текст (изходящо или вече разкрито).</summary>
    public bool ShowPlain => IsOutgoing || IsRevealed;

    /// <summary>Подател да се показва само за входящи.</summary>
    public bool ShowSender => !IsOutgoing;

    [ObservableProperty]
    private bool isRevealed;

    [ObservableProperty]
    private string displayText = "";

    private bool _animationStarted;

    partial void OnIsRevealedChanged(bool value)
    {
        OnPropertyChanged(nameof(ShowEncrypted));
        OnPropertyChanged(nameof(ShowPlain));
    }

    public void Initialize()
    {
        if (IsOutgoing || IsRevealed)
        {
            DisplayText = Plaintext;
        }
        else
        {
            DisplayText = $"🔒 {TruncatePreview()}";
        }
    }

    private string TruncatePreview()
    {
        return EncryptedPreview.Length > 60
            ? EncryptedPreview.Substring(0, 60) + "..."
            : EncryptedPreview;
    }

    public async Task RevealWithAnimationAsync()
    {
        if (_animationStarted || IsRevealed) return;
        _animationStarted = true;

        const int totalDurationMs = 1200;
        const int stepDelayMs = 50;
        var steps = totalDurationMs / stepDelayMs;
        var plaintextChars = Plaintext.ToCharArray();

        for (int step = 0; step < steps; step++)
        {
            var revealRatio = (double)(step + 1) / steps;
            var revealedCount = (int)(plaintextChars.Length * revealRatio);

            var sb = new System.Text.StringBuilder(plaintextChars.Length);
            for (int i = 0; i < plaintextChars.Length; i++)
            {
                if (i < revealedCount)
                {
                    sb.Append(plaintextChars[i]);
                }
                else if (char.IsWhiteSpace(plaintextChars[i]))
                {
                    sb.Append(plaintextChars[i]);
                }
                else
                {
                    sb.Append(ScrambleChars[Rng.Next(ScrambleChars.Length)]);
                }
            }

            DisplayText = sb.ToString();
            await Task.Delay(stepDelayMs);
        }

        DisplayText = Plaintext;
        IsRevealed = true;
    }
}

/// <summary>
/// Опция за TTL (time-to-live) на съобщение в picker-а.
/// </summary>
public sealed record TtlOption
{
    public required string Label { get; init; }
    public TimeSpan? Duration { get; init; }
}

/// <summary>
/// Един ред в сайдбара с разговори (контакт + последно съобщение).
/// </summary>
public partial class ConversationSummary : ObservableObject
{
    public required string Contact { get; init; }

    /// <summary>Първа буква за аватара.</summary>
    public string Initial => string.IsNullOrEmpty(Contact) ? "?" : Contact[..1].ToUpperInvariant();

    [ObservableProperty]
    private string lastPreview = "";

    [ObservableProperty]
    private string lastTime = "";
}