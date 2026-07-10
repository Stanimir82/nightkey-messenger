using System.ComponentModel.DataAnnotations;

namespace SecureMessenger.Server.Models;

/// <summary>
/// Временен challenge, използван за login през challenge-response протокол.
/// 
/// Поток:
/// 1. Клиентът поиска login → сървърът създава запис тук с random 32 байта
/// 2. Клиентът подписва Challenge с Ed25519 частния си ключ
/// 3. Сървърът верифицира подписа срещу запазения публичен ключ на user-а
/// 4. Ако подписът е валиден и challenge не е изтекъл → JWT token
/// 5. Challenge се маркира като използван (Consumed) — не може втори път
/// </summary>
public class LoginChallenge
{
    public int Id { get; set; }

    /// <summary>
    /// Username за който е генериран challenge-ът.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public required string Username { get; set; }

    /// <summary>
    /// 32 произволни байта, base64 encoded. Това е което клиентът подписва.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public required string Challenge { get; set; }

    /// <summary>
    /// Кога е създаден challenge-ът.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// Кога изтича валидността (5 минути след създаване).
    /// </summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>
    /// Дали challenge-ът вече е използван успешно.
    /// One-time use — защита от replay атаки.
    /// </summary>
    public bool Consumed { get; set; }
}