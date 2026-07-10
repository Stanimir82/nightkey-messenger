using System.ComponentModel.DataAnnotations;

namespace SecureMessenger.Server.Models;

/// <summary>
/// Записва един регистриран потребител на системата.
/// 
/// Сървърът пази САМО публичните ключове и метаданни.
/// Частни ключове, plaintext съобщения, пароли — НЕ се пазят тук.
/// </summary>
public class User
{
    /// <summary>
    /// Уникален ID в базата (auto-generated).
    /// </summary>
    public int Id { get; set; }

    /// <summary>
    /// Уникалният username, избран от потребителя при регистрация.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public required string Username { get; set; }

    /// <summary>
    /// Публичен X25519 ключ за key agreement.
    /// 32 байта (raw), съхраняван като base64 string в базата.
    /// </summary>
    [Required]
    [MaxLength(64)] // base64 от 32 байта = 44 символа, но даваме буфер
    public required string IdentityKeyX25519 { get; set; }

    /// <summary>
    /// Публичен Ed25519 ключ за подписи.
    /// 32 байта (raw), съхраняван като base64 string.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public required string SigningKeyEd25519 { get; set; }

    /// <summary>
    /// Имейл адрес на потребителя.
    ///
    /// Използва се САМО за второ ниво на защита (2FA) — когато устройството
    /// няма пръстов сензор, сървърът праща еднократен код (OTP) на този имейл.
    /// Не се използва за login (login-ът остава без парола, чрез Ed25519).
    ///
    /// Nullable за обратна съвместимост със стари профили, регистрирани преди
    /// добавянето на 2FA. Нови регистрации винаги подават имейл.
    /// </summary>
    [MaxLength(256)]
    [EmailAddress]
    public string? Email { get; set; }

    /// <summary>
    /// Шифрован пакет с ЧАСТНИТЕ ключове на потребителя — за възстановяване
    /// на достъп от ново/забравено устройство (username + имейл + 2FA).
    ///
    /// ВНИМАНИЕ: това е съзнателен компромис с E2E модела — частните ключове
    /// напускат устройството и се пазят на сървъра (шифровани at-rest).
    /// Nullable: стари профили (или такива без избрано възстановяване) нямат пакет.
    /// </summary>
    public string? RecoveryBundle { get; set; }

    /// <summary>
    /// Кога потребителят се е регистрирал.
    /// </summary>
    public DateTimeOffset RegisteredAt { get; set; }

    /// <summary>
    /// Последно онлайн време. Полезно за UI ("last seen") и за cleanup.
    /// </summary>
    public DateTimeOffset? LastSeenAt { get; set; }
}