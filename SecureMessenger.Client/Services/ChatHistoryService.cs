using System.Text.Json;

namespace SecureMessenger.Client.Services;

/// <summary>
/// Локален запис на историята на чатовете — за "списък с хора, с които сте
/// говорили" (като Messenger).
///
/// ВАЖНО за сигурността:
///  • Запазват се САМО нормалните съобщения (без срок). Самоунищожаващите се
///    съобщения НЕ се пишат тук — те си остават ефемерни.
///  • Историята се пази локално на това устройство (в AppData на текущия
///    Windows профил), отделно за всеки профил (alice / umit / …).
/// </summary>
public class ChatHistoryService
{
    private readonly string _filePath;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private Dictionary<string, List<StoredMessage>> _data = new(StringComparer.OrdinalIgnoreCase);
    private bool _loaded;

    public ChatHistoryService()
    {
        var profile = Environment.GetEnvironmentVariable("SECUREMSG_PROFILE") ?? "default";
        _filePath = Path.Combine(FileSystem.AppDataDirectory, $"nightkey_history_{profile}.json");
    }

    public async Task EnsureLoadedAsync()
    {
        if (_loaded) return;
        await _gate.WaitAsync();
        try
        {
            if (_loaded) return;
            if (File.Exists(_filePath))
            {
                var json = await File.ReadAllTextAsync(_filePath);
                var parsed = JsonSerializer.Deserialize<Dictionary<string, List<StoredMessage>>>(json);
                if (parsed is not null)
                    _data = new Dictionary<string, List<StoredMessage>>(parsed, StringComparer.OrdinalIgnoreCase);
            }
            _loaded = true;
        }
        catch
        {
            _data = new Dictionary<string, List<StoredMessage>>(StringComparer.OrdinalIgnoreCase);
            _loaded = true;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Запазените (нормални) съобщения за даден контакт, хронологично.</summary>
    public IReadOnlyList<StoredMessage> GetMessages(string contact)
        => _data.TryGetValue(contact, out var list)
            ? list
            : Array.Empty<StoredMessage>();

    /// <summary>Контактите с история, подредени по последно съобщение (най-ново най-горе).</summary>
    public IEnumerable<StoredConversation> GetConversations()
        => _data
            .Where(kv => kv.Value.Count > 0)
            .Select(kv => new StoredConversation(kv.Key, kv.Value[^1]))
            .OrderByDescending(c => c.Last.Timestamp);

    /// <summary>Добавя нормално съобщение към историята на контакта и записва на диск.</summary>
    public async Task AppendAsync(string contact, StoredMessage msg)
    {
        await EnsureLoadedAsync();
        await _gate.WaitAsync();
        try
        {
            if (!_data.TryGetValue(contact, out var list))
            {
                list = new List<StoredMessage>();
                _data[contact] = list;
            }
            list.Add(msg);
            await SaveNoLockAsync();
        }
        catch
        {
            // тих fail — историята е "best effort", не бива да чупи чата
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task SaveNoLockAsync()
    {
        var json = JsonSerializer.Serialize(_data);
        await File.WriteAllTextAsync(_filePath, json);
    }

    /// <summary>
    /// Преименува контакт в историята (когато събеседник смени потребителското си име).
    /// Слива съобщенията под новото име, за да не се появи нов разговор.
    /// </summary>
    public async Task RenameContactAsync(string oldName, string newName)
    {
        if (string.IsNullOrWhiteSpace(oldName) || string.IsNullOrWhiteSpace(newName)
            || string.Equals(oldName, newName, StringComparison.OrdinalIgnoreCase))
            return;

        await EnsureLoadedAsync();
        await _gate.WaitAsync();
        try
        {
            if (!_data.TryGetValue(oldName, out var oldMsgs))
                return; // нямаме история с този контакт — нищо за местене

            // Обновяваме името на подателя във входящите редове.
            foreach (var m in oldMsgs)
                if (!m.IsOutgoing && string.Equals(m.SenderUsername, oldName, StringComparison.OrdinalIgnoreCase))
                    m.SenderUsername = newName;

            if (_data.TryGetValue(newName, out var existing))
            {
                existing.AddRange(oldMsgs);
                existing.Sort((a, b) => a.Timestamp.CompareTo(b.Timestamp));
            }
            else
            {
                _data[newName] = oldMsgs;
            }

            _data.Remove(oldName);
            await SaveNoLockAsync();
        }
        catch
        {
            // тих fail
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Изтрива цялата локална история на този профил (при reset на профила).</summary>
    public async Task ClearAsync()
    {
        await _gate.WaitAsync();
        try
        {
            _data.Clear();
            _loaded = true;
            if (File.Exists(_filePath))
                File.Delete(_filePath);
        }
        catch
        {
            // тих fail
        }
        finally
        {
            _gate.Release();
        }
    }
}

/// <summary>Един запазен ред от историята.</summary>
public sealed class StoredMessage
{
    public bool IsOutgoing { get; set; }
    public string SenderUsername { get; set; } = "";
    public string Text { get; set; } = "";

    /// <summary>
    /// Ciphertext preview за входящи съобщения — за да се покажат пак като
    /// "шифровано (натисни за дешифроване)" при зареждане на историята,
    /// както изглеждат на живо. За изходящи остава празно.
    /// </summary>
    public string EncryptedPreview { get; set; } = "";

    public DateTimeOffset Timestamp { get; set; }
}

/// <summary>Контакт + последното му съобщение (за сайдбара).</summary>
public sealed record StoredConversation(string Contact, StoredMessage Last);
