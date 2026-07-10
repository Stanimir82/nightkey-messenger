using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SecureMessenger.Client.Services;
using SecureMessenger.Shared.Crypto;
using SecureMessenger.Shared.Dtos;
using System.Text;

namespace SecureMessenger.Client.ViewModels;

/// <summary>
/// Логика за регистрация на нов потребител.
/// 
/// Поток:
/// 1. Потребителят въвежда username
/// 2. Клиентът генерира X25519 + Ed25519 keypairs локално
/// 3. Клиентът подписва username с Ed25519 (proof-of-possession)
/// 4. Праща UserRegistration към сървъра
/// 5. При успех: запазва частните ключове в SecureStorage
/// </summary>
public partial class RegistrationViewModel : ObservableObject
{
    private readonly ApiClient _api;
    private readonly KeyStorageService _keyStorage;

    public RegistrationViewModel(ApiClient api, KeyStorageService keyStorage)
    {
        _api = api;
        _keyStorage = keyStorage;
    }

    [ObservableProperty]
    private string username = "";

    /// <summary>Имейл за 2FA fallback (когато устройството няма пръстов сензор).</summary>
    [ObservableProperty]
    private string email = "";

    [ObservableProperty]
    private string statusMessage = "";

    [ObservableProperty]
    private bool isBusy;

    [ObservableProperty]
    private bool isError;

    [RelayCommand]
    private async Task RegisterAsync()
    {
        if (string.IsNullOrWhiteSpace(Username) || Username.Length < 3 || Username.Length > 32)
        {
            SetError("Username трябва да е между 3 и 32 символа.");
            return;
        }

        // Имейлът е нужен за 2FA fallback по имейл (ако устройството няма пръстов сензор).
        var trimmedEmail = (Email ?? "").Trim();
        if (string.IsNullOrWhiteSpace(trimmedEmail) ||
            !new System.ComponentModel.DataAnnotations.EmailAddressAttribute().IsValid(trimmedEmail))
        {
            SetError("Въведете валиден имейл (нужен за 2FA по имейл).");
            return;
        }

        if (IsBusy) return;
        IsBusy = true;
        IsError = false;
        StatusMessage = "Генериране на криптографски ключове...";

        try
        {
            // 1. Генерираме keypairs локално — частните ключове никога не напускат устройството
            var (identityPublic, identityPrivate) = CryptoService.GenerateX25519KeyPair();
            var (signingPublic, signingPrivate) = CryptoService.GenerateEd25519KeyPair();

            StatusMessage = "Подписване на proof-of-possession...";

            // 2. Подписваме username с Ed25519 (proof-of-possession)
            var usernameBytes = Encoding.UTF8.GetBytes(Username);
            var signature = CryptoService.Sign(usernameBytes, signingPrivate);

            // 3. Подготвяме DTO-то
            var registration = new UserRegistration
            {
                Username = Username,
                IdentityKeyX25519 = Convert.ToBase64String(identityPublic),
                SigningKeyEd25519 = Convert.ToBase64String(signingPublic),
                ProofOfPossession = Convert.ToBase64String(signature),
                Email = trimmedEmail,
                // Частните ключове за server-side възстановяване (username+имейл+2FA от ново устройство).
                IdentityPrivateKeyX25519 = Convert.ToBase64String(identityPrivate),
                SigningPrivateKeyEd25519 = Convert.ToBase64String(signingPrivate)
            };

            StatusMessage = "Изпращане към сървъра...";

            // 4. Изпращаме към сървъра
            var result = await _api.RegisterAsync(registration);

            if (!result.Success)
            {
                SetError($"Регистрацията се провали: {result.ErrorMessage}");
                return;
            }

            // 5. При успех — запазваме частните ключове локално
            await _keyStorage.SaveKeysAsync(
                Username,
                identityPublic, identityPrivate,
                signingPublic, signingPrivate);

            // Запазваме имейла локално, за да се попълва автоматично при вход.
            await _keyStorage.SaveEmailAsync(trimmedEmail);

            // Махаме евентуален стар JWT от предишна самоличност на този профил —
            // иначе старият токен би се ползвал и сървърът ще върне "Sender mismatch".
            _keyStorage.RemoveToken();
            _keyStorage.SetAutoLoginSuppressed(false);

            StatusMessage = "Успешна регистрация! Влизане…";

            // Отиваме директно към Login и автоматично стартираме входа → 2FA.
            LoginViewModel.AutoLoginAfterRegister = true;
            await Shell.Current.GoToAsync("//login");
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

    private void SetError(string message)
    {
        StatusMessage = message;
        IsError = true;
    }
}