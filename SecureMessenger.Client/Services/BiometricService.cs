using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace SecureMessenger.Client.Services;

/// <summary>
/// Резултат от опит за биометрична проверка.
/// </summary>
public enum FingerprintOutcome
{
    /// <summary>Отпечатъкът е разпознат успешно.</summary>
    Success,
    /// <summary>Сензорът работи, но проверката се провали (грешен пръст и т.н.).</summary>
    Failed,
    /// <summary>Устройството няма пръстов сензор.</summary>
    NoSensor,
    /// <summary>Възникна грешка (услугата е спряна, права и т.н.).</summary>
    Error
}

public sealed record FingerprintResult(FingerprintOutcome Outcome, string Message)
{
    public bool IsSuccess => Outcome == FingerprintOutcome.Success;
}

/// <summary>
/// Биометрична проверка през Windows Biometric Framework (WinBio).
///
/// ВАЖНО — само ПРЪСТОВ ОТПЕЧАТЪК:
/// <see cref="IsFingerprintSensorAvailable"/> пита WinBio конкретно за устройства
/// от тип WINBIO_TYPE_FINGERPRINT. Лицево разпознаване, ирис, PIN и т.н. НЕ се
/// броят — точно както е изискването. Ако няма пръстов сензор, приложението
/// минава към 2FA по имейл.
///
/// Самата проверка (<see cref="AuthenticateAsync"/>) използва WinBioIdentify
/// върху системния пул от ПРЪСТОВИ сензори, така че се ползва изключително
/// отпечатък.
///
/// Цялата native логика е заобиколена с try/catch и проверка за Windows —
/// при каквато и да е грешка връщаме резултат, който води до imейл fallback.
/// </summary>
public sealed class BiometricService
{
    // WINBIO_BIOMETRIC_TYPE
    private const uint WINBIO_TYPE_FINGERPRINT = 0x00000008;
    // WINBIO_POOL_TYPE
    private const uint WINBIO_POOL_SYSTEM = 0x00000001;
    // WINBIO_SESSION_FLAGS
    private const uint WINBIO_FLAG_DEFAULT = 0x00000000;
    private const int S_OK = 0;

    /// <summary>
    /// Има ли това устройство ПРЪСТОВ сензор (и работеща биометрична услуга)?
    /// Това е решаващата проверка: при false → 2FA по имейл.
    /// </summary>
    public bool IsFingerprintSensorAvailable()
    {
        if (!OperatingSystem.IsWindows())
            return false;

        IntPtr unitSchemaArray = IntPtr.Zero;
        try
        {
            var hr = WinBioEnumBiometricUnits(
                WINBIO_TYPE_FINGERPRINT,
                out unitSchemaArray,
                out IntPtr unitCount);

            if (hr != S_OK)
                return false;

            return unitCount.ToInt64() > 0;
        }
        catch
        {
            // DLL липсва / услугата е спряна / нямаме права → третираме като "няма сензор".
            return false;
        }
        finally
        {
            if (unitSchemaArray != IntPtr.Zero)
            {
                try { WinBioFree(unitSchemaArray); } catch { /* ignore */ }
            }
        }
    }

    /// <summary>
    /// Иска от потребителя да допре пръстовия сензор и проверява отпечатъка.
    /// Блокиращата native операция се изпълнява на фонов thread.
    /// </summary>
    public Task<FingerprintResult> AuthenticateAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult(new FingerprintResult(
                FingerprintOutcome.NoSensor, "Биометрията е налична само на Windows."));

        return Task.Run(() => Authenticate(), ct);
    }

    [SupportedOSPlatform("windows")]
    private FingerprintResult Authenticate()
    {
        IntPtr session = IntPtr.Zero;
        IntPtr identityBuffer = IntPtr.Zero;

        try
        {
            var openHr = WinBioOpenSession(
                WINBIO_TYPE_FINGERPRINT,
                WINBIO_POOL_SYSTEM,
                WINBIO_FLAG_DEFAULT,
                IntPtr.Zero,   // всички unit-и
                IntPtr.Zero,   // unit count = 0
                IntPtr.Zero,   // default database
                out session);

            if (openHr != S_OK)
            {
                return new FingerprintResult(
                    FingerprintOutcome.Error,
                    "Биометричната услуга не можа да се отвори.");
            }

            // WINBIO_IDENTITY е ~76 байта (Type + union с SID до 68 байта).
            // Заделяме с буфер; не интерпретираме съдържанието — нужен е само
            // валиден изходен указател за WinBioIdentify.
            identityBuffer = Marshal.AllocHGlobal(80);
            for (var i = 0; i < 80; i++)
                Marshal.WriteByte(identityBuffer, i, 0);

            // Блокира докато потребителят допре сензора или възникне грешка.
            var identifyHr = WinBioIdentify(
                session,
                out uint _,          // UnitId
                identityBuffer,      // Identity (out)
                out byte _,          // SubFactor
                out uint _);         // RejectDetail

            if (identifyHr == S_OK)
            {
                return new FingerprintResult(
                    FingerprintOutcome.Success, "Отпечатъкът е потвърден.");
            }

            // Всеки друг HRESULT (несъвпадение, отказ, timeout) → неуспех.
            return new FingerprintResult(
                FingerprintOutcome.Failed, "Отпечатъкът не е разпознат. Опитайте отново.");
        }
        catch (Exception ex)
        {
            return new FingerprintResult(
                FingerprintOutcome.Error, $"Биометрична грешка: {ex.Message}");
        }
        finally
        {
            if (identityBuffer != IntPtr.Zero)
                Marshal.FreeHGlobal(identityBuffer);
            if (session != IntPtr.Zero)
            {
                try { WinBioCloseSession(session); } catch { /* ignore */ }
            }
        }
    }

    // ============================================================
    // WinBio P/Invoke (winbio.dll)
    // ============================================================

    [DllImport("winbio.dll", EntryPoint = "WinBioEnumBiometricUnits")]
    private static extern int WinBioEnumBiometricUnits(
        uint factor,
        out IntPtr unitSchemaArray,
        out IntPtr unitCount);

    [DllImport("winbio.dll", EntryPoint = "WinBioOpenSession")]
    private static extern int WinBioOpenSession(
        uint factor,
        uint poolType,
        uint flags,
        IntPtr unitArray,
        IntPtr unitCount,
        IntPtr databaseId,
        out IntPtr sessionHandle);

    [DllImport("winbio.dll", EntryPoint = "WinBioIdentify")]
    private static extern int WinBioIdentify(
        IntPtr sessionHandle,
        out uint unitId,
        IntPtr identity,
        out byte subFactor,
        out uint rejectDetail);

    [DllImport("winbio.dll", EntryPoint = "WinBioCloseSession")]
    private static extern int WinBioCloseSession(IntPtr sessionHandle);

    [DllImport("winbio.dll", EntryPoint = "WinBioFree")]
    private static extern int WinBioFree(IntPtr address);
}
