using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SecureMessenger.Client.Services;
using SecureMessenger.Shared.Crypto;

namespace SecureMessenger.Client.ViewModels;

/// <summary>
/// Логика за login през challenge-response + двуфакторна автентикация (2FA).
///
/// Поток:
/// 1. Потребителят натиска "Вход" (username е в SecureStorage от регистрацията).
/// 2. Клиентът иска challenge, подписва го с Ed25519 частния ключ и праща
///    подписа на сървъра (/verify). Сървърът връща кратко-живеещ pre-auth токен.
/// 3. ВТОРИ ФАКТОР — клиентът проверява хардуера:
///    • Има пръстов сензор → биометрична проверка (WinBio) → /2fa/fingerprint.
///    • Няма пръстов сензор → 6-цифрен код по имейл → /2fa/email/verify.
/// 4. Чак след успешен втори фактор сървърът връща пълния JWT, който пазим.
/// </summary>
public partial class LoginViewModel : ObservableObject
{
    private readonly ApiClient _api;
    private readonly KeyStorageService _keyStorage;
    private readonly BiometricService _biometrics;

    private string _preAuthToken = "";
    private CancellationTokenSource? _resendCts;

    /// <summary>В режим възстановяване ли сме (няма локални ключове).</summary>
    private bool _isRecovery;

    /// <summary>Същото като _isRecovery, но за binding в XAML (за коректни надписи).</summary>
    [ObservableProperty]
    private bool isRecoveryMode;

    /// <summary>
    /// Вдига се от регистрацията: при следващото отваряне на Login екрана
    /// автоматично стартираме входа (за да отиде директно към 2FA).
    /// </summary>
    public static bool AutoLoginAfterRegister;

    public LoginViewModel(ApiClient api, KeyStorageService keyStorage, BiometricService biometrics)
    {
        _api = api;
        _keyStorage = keyStorage;
        _biometrics = biometrics;
    }

    [ObservableProperty]
    private string username = "";

    /// <summary>Имейл (за 2FA код). Попълва се автоматично от запазения профил.</summary>
    [ObservableProperty]
    private string email = "";

    [ObservableProperty]
    private string statusMessage = "";

    [ObservableProperty]
    private bool isBusy;

    [ObservableProperty]
    private bool isError;

    // ---- Видимост на отделните фази (за XAML) ----

    /// <summary>Първоначалната форма за вход е видима.</summary>
    [ObservableProperty]
    private bool isLoginStage = true;

    /// <summary>Стъпката за втори фактор е видима.</summary>
    [ObservableProperty]
    private bool is2faStage;

    /// <summary>В 2FA стъпката: режим пръстов отпечатък.</summary>
    [ObservableProperty]
    private bool isFingerprintMode;

    /// <summary>В 2FA стъпката: режим имейл код.</summary>
    [ObservableProperty]
    private bool isEmailMode;

    /// <summary>Входът е завършен успешно.</summary>
    [ObservableProperty]
    private bool isLoginComplete;

    /// <summary>Има ли запазен профил на това устройство (за профил-плочката).</summary>
    [ObservableProperty]
    private bool hasProfile;

    /// <summary>Няма профил на това устройство (за празното състояние). Обратното на HasProfile.</summary>
    [ObservableProperty]
    private bool noProfile = true;

    // ---- Пръстов отпечатък ----

    [ObservableProperty]
    private string fingerprintStatus = "Допрете сензора или натиснете бутона.";

    /// <summary>Дали изобщо да показваме опцията за пръстов отпечатък
    /// (само ако устройството има сензор).</summary>
    [ObservableProperty]
    private bool fingerprintAvailable;

    // ---- Имейл код ----

    [ObservableProperty]
    private string maskedEmail = "";

    [ObservableProperty]
    private string otpCode = "";

    [ObservableProperty]
    private string otpHelper = "Въведете 6-цифрения код от имейла.";

    [ObservableProperty]
    private bool otpHasError;

    [ObservableProperty]
    private bool canResend;

    [ObservableProperty]
    private string resendLabel = "Изпрати нов код";

    /// <summary>
    /// Презарежда username от SecureStorage (ако е регистриран преди).
    /// </summary>
    public async Task LoadAsync()
    {
        var savedUsername = await _keyStorage.GetUsernameAsync();
        var savedEmail = await _keyStorage.GetEmailAsync();

        if (!string.IsNullOrWhiteSpace(savedUsername))
            Username = savedUsername;
        if (!string.IsNullOrWhiteSpace(savedEmail))
            Email = savedEmail;

        HasProfile = !string.IsNullOrWhiteSpace(savedUsername);
        NoProfile = !HasProfile;
        StatusMessage = "";
    }

    // ============================================================
    // ФАЗА 1 — подпис на challenge
    // ============================================================

    [RelayCommand]
    private async Task LoginAsync()
    {
        if (string.IsNullOrWhiteSpace(Username))
        {
            SetError("Няма username за вход.");
            return;
        }

        if (IsBusy) return;
        ResetToLoginStage();
        IsBusy = true;
        IsError = false;
        StatusMessage = "Иска challenge от сървъра...";

        try
        {
            // 0. Ако това устройство няма ключове → възстановяване (username + имейл + 2FA).
            var signingPrivate = await _keyStorage.GetSigningPrivateKeyAsync();
            if (signingPrivate is null)
            {
                await StartRecoveryAsync();
                return;
            }

            // 1. Challenge
            var challengeResult = await _api.RequestChallengeAsync(Username);
            if (!challengeResult.Success)
            {
                SetError($"Challenge грешка: {challengeResult.ErrorMessage}");
                return;
            }

            var challengeBase64 = challengeResult.Data!.Challenge;
            StatusMessage = "Подписване на challenge...";

            // 3. Подпис
            var challengeBytes = Convert.FromBase64String(challengeBase64);
            var signature = CryptoService.Sign(challengeBytes, signingPrivate);
            var signatureBase64 = Convert.ToBase64String(signature);

            StatusMessage = "Верифициране със сървъра...";

            // 4. Verify → pre-auth токен
            var verifyResult = await _api.VerifyChallengeAsync(Username, challengeBase64, signatureBase64);
            if (!verifyResult.Success)
            {
                SetError($"Входът се провали: {verifyResult.ErrorMessage}");
                return;
            }

            _preAuthToken = verifyResult.Data!.PreAuthToken;
            MaskedEmail = verifyResult.Data.MaskedEmail ?? "";

            // 5. Втори фактор
            await BeginTwoFactorAsync(emailAvailable: verifyResult.Data.EmailAvailable);
        }
        catch (Exception ex)
        {
            SetError($"Грешка: {ex.Message}");
        }
        finally
        {
            IsBusy = false;
        }
    }

    // ============================================================
    // ВЪЗСТАНОВЯВАНЕ (ново/забравено устройство)
    // ============================================================

    private async Task StartRecoveryAsync()
    {
        if (string.IsNullOrWhiteSpace(Email))
        {
            SetError("Това устройство няма ключове. Въведете имейл, за да възстановите достъп.");
            return;
        }

        StatusMessage = "Изпращане на код за възстановяване…";
        var result = await _api.RecoverStartAsync(Username, Email);
        if (!result.Success)
        {
            SetError(result.ErrorMessage ?? "Възстановяването се провали.");
            return;
        }

        _preAuthToken = result.Data!.PreAuthToken;
        MaskedEmail = string.IsNullOrWhiteSpace(result.Data.MaskedEmail) ? Email : result.Data.MaskedEmail!;
        _isRecovery = true;
        IsRecoveryMode = true;

        IsLoginStage = false;
        Is2faStage = true;
        IsFingerprintMode = false;
        FingerprintAvailable = false;
        IsEmailMode = true;
        OtpCode = "";
        OtpHasError = false;
        OtpHelper = $"Изпратихме код за възстановяване на {MaskedEmail}.";
        StatusMessage = "Ключовете ще бъдат възстановени след въвеждане на кода.";
        StartResendCountdown();
    }

    // ============================================================
    // ФАЗА 2 — избор на втори фактор според хардуера
    // ============================================================

    private async Task BeginTwoFactorAsync(bool emailAvailable)
    {
        IsRecoveryMode = false; // нормално 2FA след подпис, не възстановяване
        IsLoginStage = false;
        Is2faStage = true;
        StatusMessage = "Криптографският подпис е потвърден. Втора стъпка (2FA).";

        // РЕШАВАЩАТА ПРОВЕРКА: има ли устройството ПРЪСТОВ сензор?
        FingerprintAvailable = _biometrics.IsFingerprintSensorAvailable();

        if (FingerprintAvailable)
        {
            // Има пръстов сензор → използваме отпечатък.
            EnterFingerprintMode();
        }
        else
        {
            // Няма пръстов сензор → fallback към имейл код.
            if (!emailAvailable)
            {
                SetError("Устройството няма пръстов сензор, а профилът няма имейл за 2FA. " +
                         "Регистрирайте се отново с имейл.");
                return;
            }
            await EnterEmailModeAsync();
        }
    }

    private void EnterFingerprintMode()
    {
        IsFingerprintMode = true;
        IsEmailMode = false;
        OtpHasError = false;
        FingerprintStatus = "Допрете пръстовия сензор или натиснете бутона.";
    }

    [RelayCommand]
    private async Task ScanFingerprintAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        OtpHasError = false;
        FingerprintStatus = "Сканиране…";

        try
        {
            var result = await _biometrics.AuthenticateAsync();
            if (!result.IsSuccess)
            {
                FingerprintStatus = result.Message;
                return;
            }

            FingerprintStatus = "Отпечатъкът е потвърден. Завършване…";

            var tokenResult = await _api.CompleteFingerprintAsync(_preAuthToken);
            if (!tokenResult.Success)
            {
                FingerprintStatus = $"Сървърна грешка: {tokenResult.ErrorMessage}";
                return;
            }

            await CompleteLoginAsync(tokenResult.Data!.Token);
        }
        catch (Exception ex)
        {
            FingerprintStatus = $"Грешка: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    // ---- Имейл код ----

    [RelayCommand]
    private async Task SwitchToEmailAsync()
    {
        await EnterEmailModeAsync();
    }

    [RelayCommand]
    private void SwitchToFingerprint()
    {
        if (!FingerprintAvailable) return;
        StopResendCountdown();
        IsEmailMode = false;
        EnterFingerprintMode();
    }

    private async Task EnterEmailModeAsync()
    {
        IsFingerprintMode = false;
        IsEmailMode = true;
        OtpCode = "";
        OtpHasError = false;
        OtpHelper = "Изпращане на код…";

        var sendResult = await _api.SendEmailOtpAsync(_preAuthToken);
        if (!sendResult.Success)
        {
            OtpHasError = true;
            OtpHelper = sendResult.ErrorMessage ?? "Кодът не можа да бъде изпратен.";
            return;
        }

        if (!string.IsNullOrWhiteSpace(sendResult.Data?.MaskedEmail))
            MaskedEmail = sendResult.Data!.MaskedEmail!;

        OtpHelper = $"Изпратихме 6-цифрен код на {MaskedEmail}.";
        StartResendCountdown();
    }

    [RelayCommand]
    private async Task ResendOtpAsync()
    {
        if (!CanResend) return;
        if (_isRecovery)
            await StartRecoveryAsync();
        else
            await EnterEmailModeAsync();
    }

    [RelayCommand]
    private async Task VerifyOtpAsync()
    {
        if (IsBusy) return;

        var code = (OtpCode ?? "").Trim();
        if (code.Length != 6 || !code.All(char.IsDigit))
        {
            OtpHasError = true;
            OtpHelper = "Кодът трябва да е 6 цифри.";
            return;
        }

        IsBusy = true;
        OtpHasError = false;
        OtpHelper = "Проверка…";

        try
        {
            // Режим възстановяване: сверяваме кода и възстановяваме ключовете.
            if (_isRecovery)
            {
                var rec = await _api.RecoverVerifyAsync(_preAuthToken, code);
                if (!rec.Success)
                {
                    OtpHasError = true;
                    OtpHelper = rec.ErrorMessage ?? "Грешен код — опитайте отново.";
                    OtpCode = "";
                    return;
                }

                var d = rec.Data!;
                await _keyStorage.SaveKeysAsync(
                    d.Username,
                    Convert.FromBase64String(d.IdentityPublic),
                    Convert.FromBase64String(d.IdentityPrivate),
                    Convert.FromBase64String(d.SigningPublic),
                    Convert.FromBase64String(d.SigningPrivate));
                await _keyStorage.SaveEmailAsync(Email);

                Username = d.Username;
                HasProfile = true;
                _isRecovery = false;
                StopResendCountdown();
                await CompleteLoginAsync(d.Token);
                return;
            }

            var tokenResult = await _api.VerifyEmailOtpAsync(_preAuthToken, code);
            if (!tokenResult.Success)
            {
                OtpHasError = true;
                OtpHelper = tokenResult.ErrorMessage ?? "Грешен код — опитайте отново.";
                OtpCode = "";
                return;
            }

            StopResendCountdown();
            await CompleteLoginAsync(tokenResult.Data!.Token);
        }
        catch (Exception ex)
        {
            OtpHasError = true;
            OtpHelper = $"Грешка: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    // ============================================================
    // Завършване
    // ============================================================

    private async Task CompleteLoginAsync(string token)
    {
        await _keyStorage.SaveTokenAsync(token);
        _keyStorage.SetAutoLoginSuppressed(false); // вече сме влезли → разреши auto-login пак
        Is2faStage = false;
        IsFingerprintMode = false;
        IsEmailMode = false;
        IsLoginComplete = true;
        IsError = false;
        StatusMessage = "Успешен вход! Сесията е валидна 24 часа.";
    }

    private void ResetToLoginStage()
    {
        StopResendCountdown();
        _preAuthToken = "";
        _isRecovery = false;
        IsRecoveryMode = false;
        Is2faStage = false;
        IsFingerprintMode = false;
        IsEmailMode = false;
        IsLoginComplete = false;
        OtpCode = "";
        OtpHasError = false;
        IsLoginStage = true;
    }

    // ---- Брояч за повторно изпращане (30 секунди) ----

    private void StartResendCountdown()
    {
        StopResendCountdown();
        CanResend = false;
        _resendCts = new CancellationTokenSource();
        _ = RunResendCountdownAsync(_resendCts.Token);
    }

    private async Task RunResendCountdownAsync(CancellationToken ct)
    {
        try
        {
            for (var seconds = 30; seconds > 0; seconds--)
            {
                var s = seconds;
                MainThread.BeginInvokeOnMainThread(() => ResendLabel = $"Нов код след {s} с");
                await Task.Delay(1000, ct);
            }
            MainThread.BeginInvokeOnMainThread(() =>
            {
                CanResend = true;
                ResendLabel = "Изпрати нов код";
            });
        }
        catch (OperationCanceledException)
        {
            // прекъснат — нормално при смяна на режим/изход
        }
        catch
        {
            // не позволяваме фоновата задача да срине приложението
        }
    }

    private void StopResendCountdown()
    {
        _resendCts?.Cancel();
        _resendCts?.Dispose();
        _resendCts = null;
    }

    private void SetError(string message)
    {
        StatusMessage = message;
        IsError = true;
    }
}
