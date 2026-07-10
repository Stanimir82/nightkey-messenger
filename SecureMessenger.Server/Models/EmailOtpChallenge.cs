using System.ComponentModel.DataAnnotations;

namespace SecureMessenger.Server.Models;

/// <summary>
/// Еднократен код (OTP), изпратен по имейл като ВТОРИ фактор при login.
///
/// Този механизъм се ползва само когато устройството на потребителя НЯМА
/// пръстов сензор. Поток:
/// 1. Клиентът премина успешно през challenge-response (Ed25519 подпис)
///    и получи кратко-живеещ "pre-auth" токен.
/// 2. Понеже няма биометрия, клиентът иска код по имейл.
/// 3. Сървърът генерира 6-цифрен код, пази САМО неговия SHA-256 хеш тук
///    и праща кода на имейла на потребителя.
/// 4. Клиентът въвежда кода → сървърът сверява хеша → издава пълния JWT.
///
/// Самият код никога не се пази в базата (само хешът), за да не изтече при
/// компрометиране на базата.
/// </summary>
public class EmailOtpChallenge
{
    public int Id { get; set; }

    /// <summary>
    /// Username, за който е издаден кодът.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public required string Username { get; set; }

    /// <summary>
    /// SHA-256 хеш на 6-цифрения код, base64 encoded.
    /// Пазим хеша, а не самия код.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public required string CodeHash { get; set; }

    /// <summary>
    /// Кога е създаден кодът.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// Кога изтича валидността (обикновено 10 минути след създаване).
    /// </summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>
    /// Дали кодът вече е използван успешно (one-time use).
    /// </summary>
    public bool Consumed { get; set; }

    /// <summary>
    /// Брой неуспешни опити за въвеждане. След определен праг кодът
    /// се блокира, за да няма brute force върху 6-цифрен код.
    /// </summary>
    public int Attempts { get; set; }
}
