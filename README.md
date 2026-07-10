# Nightkey — End-to-End Encrypted Desktop Messenger

Nightkey is a desktop messaging application with **end-to-end encryption (E2EE)**. Messages are encrypted on the sender's device and can only be read by the intended recipient — the server never has access to message content or private keys. Even a fully compromised server only ever sees ciphertext.

This project was developed as a graduation thesis at Plovdiv University "Paisii Hilendarski".

> **Security note:** This is an academic project. It demonstrates modern E2EE concepts using proven cryptographic primitives, but it has not undergone a professional security audit and is not intended for production use.

## Key Features

- **End-to-end encryption** — every message is encrypted locally before it leaves the device.
- **Passwordless login** — challenge–response authentication using Ed25519 signatures. No password ever travels over the network.
- **Two-factor authentication** — fingerprint sensor (Windows Hello / WinBio) when available, otherwise a one-time code sent by email.
- **Self-destructing messages** — optional time-to-live (TTL) on messages.
- **Encrypted file attachments** — with local safety analysis (magic-byte type detection, dangerous-extension and macro/auto-action checks) before saving.
- **Safety Numbers** — verify a conversation is free of a man-in-the-middle (MITM) attack.
- **Account recovery** — optional recovery from a new device via username + email + 2FA.

## Architecture

The system is split into two zones by a clear trust boundary:

- **Client (trusted zone).** Holds the private keys (in SecureStorage), performs all encryption and decryption. Plaintext exists only here.
- **Server (untrusted zone).** Routes only encrypted envelopes, stores a registry of public keys, and never sees message content or private keys.

Only an `EncryptedEnvelope` — ciphertext, nonce, ephemeral public key and signature — ever crosses the boundary.

## Cryptography

Built entirely on established primitives — no custom cryptography:

- **X25519** — key agreement (ECDH)
- **Ed25519** — digital signatures
- **AES-256-GCM** — authenticated encryption (AEAD)
- **HKDF-SHA256** — key derivation

A fresh ephemeral X25519 key is generated for every message, providing **forward secrecy**. Cryptography is implemented via **NSec.Cryptography** (on top of libsodium).

### Message flow

1. Generate an ephemeral X25519 key (new per message).
2. ECDH with the recipient's public key → shared secret.
3. HKDF-SHA256 derives a symmetric key from the shared secret.
4. AES-256-GCM encrypts the message.
5. Ed25519 signs the envelope.
6. The server relays only the ciphertext; the recipient reverses the process.

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Client (frontend) | .NET MAUI, XAML, MVVM (CommunityToolkit.Mvvm) |
| Server (backend) | ASP.NET Core (Minimal APIs), SignalR |
| Database | PostgreSQL via Entity Framework Core |
| Cryptography | NSec.Cryptography (libsodium) |
| Email (2FA) | MailKit (SMTP) |
| File analysis | PdfPig, MetadataExtractor, DocumentFormat.OpenXml |
| Testing | xUnit |
| Language / runtime | C# / .NET |

## Security Analysis

Five documented attacks were tested against the codebase, each with a corresponding defense:

| Attack | Defense |
|--------|---------|
| Replay | Unique message ID + UNIQUE constraint in the database |
| Brute force (login) | Rate limiting (5 requests/min) on auth endpoints |
| SQL injection | Parameterized queries via EF Core |
| JWT forgery | Validation of signature, issuer, audience and expiry |
| MITM (key substitution) | Safety Numbers compared over a trusted channel |

## Project Structure

```
SecureMessenger.Client    # .NET MAUI desktop client (frontend)
SecureMessenger.Server    # ASP.NET Core server (backend)
SecureMessenger.Shared    # Shared library: cryptography, file analysis, DTOs
SecureMessenger.Tests     # Unit tests (xUnit)
SecureMessenger.PenTest   # Penetration-testing project
```

## Getting Started

### Prerequisites

- .NET SDK (10.0 or later)
- PostgreSQL

### Configuration (secrets)

No secrets are committed to this repository. `appsettings.json` ships with empty placeholder values. Provide real values locally through a git-ignored `appsettings.Development.json` (or .NET user-secrets) in `SecureMessenger.Server`:

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Host=localhost;Port=5432;Database=messenger_dev;Username=postgres;Password=YOUR_DB_PASSWORD"
  },
  "Jwt": {
    "Secret": "a-random-string-at-least-32-characters-long"
  },
  "Smtp": {
    "User": "[email protected]",
    "FromEmail": "[email protected]"
  }
}
```

Store the SMTP app password via user-secrets (recommended):

```bash
cd SecureMessenger.Server
dotnet user-secrets set "Smtp:Password" "your-app-password"
```

### Run

```bash
# 1. Apply database migrations
cd SecureMessenger.Server
dotnet ef database update

# 2. Start the server
dotnet run

# 3. In another terminal, run the client
cd ../SecureMessenger.Client
dotnet build -t:Run
```

## Limitations & Future Work

- Optional account recovery stores an encrypted key bundle on the server (a deliberate convenience/security trade-off). A passphrase-derived (zero-knowledge) key is the planned improvement.
- Metadata (who talks to whom, and when) remains visible for routing.
- No full Double Ratchet yet (planned, for post-compromise security).
- Planned: group chats (Sender Keys / MLS), mobile clients (Android / iOS), HTTPS/TLS and infrastructure hardening, TOTP authenticator.

## Author

**Stanimir Algachev** — graduation thesis, Plovdiv University "Paisii Hilendarski", 2026.
