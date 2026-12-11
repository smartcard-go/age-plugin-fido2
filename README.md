# age-plugin-fido2

Vendor-neutral [age](https://age-encryption.org) plugin for any FIDO2 / CTAP2 authenticator supporting the `hmac-secret` (or CTAP 2.3 `hmac-secret-mc`) PRF extension, over USB HID and NFC / PC/SC CCID.

## Post-Quantum Hybrid Design

- `age-plugin-fido2` derives a deterministic **ML-KEM-768 + P-256** hybrid HPKE keypair (`hpke.MLKEM768P256().DeriveKeyPair`) from the hardware authenticator's 32-byte `hmac-secret` output and a per-identity 32-byte salt via HKDF-SHA256.
- Recipients are standard **`age1tagpq1...`** (`filippo.io/age/tag` `mlkem768p256tagv2`) strings — callers can encrypt with stock `age -r age1tagpq1...` even when no FIDO2 authenticator is attached or the plugin is absent.
- The `AGE-PLUGIN-FIDO2-1...` identity embeds `SHA-256(recipient)` so decryption verifies the 4-byte `mlkem768p256tagv2` stanza tag in software **without touching hardware** when an encrypted file is not addressed to that key.
- Supports single-touch enrollment on CTAP 2.2/2.3 authenticators advertising `hmac-secret-mc`, with automatic two-touch (`MakeCredential` + `GetAssertion`) fallback on CTAP 2.0/2.1 tokens.

## Usage

```sh
# Install on PATH so age discovers age-plugin-fido2 automatically
go install github.com/smartcard-go/age-plugin-fido2/cmd/age-plugin-fido2@latest

# Inspect connected FIDO2 authenticators (USB HID and NFC/CCID)
age-plugin-fido2 list

# Generate an identity (touches your authenticator)
age-plugin-fido2 keygen -o fido2-identity.txt

# Encrypt using the public age1tagpq1... recipient (no hardware required)
age -r age1tagpq1... -o secret.age secret.txt

# Decrypt using the identity (prompts for touch/PIN only if tag matches)
age -d -i fido2-identity.txt -o secret.txt secret.age
```

## Configuration & Environment

Settings are resolved in standard order: command-line flags > environment variables (`AGE_PLUGIN_FIDO2_*`) > config file (`~/.config/age-plugin-fido2/config.yaml|toml|json`):

- `device` / `-d, --device` (`AGE_PLUGIN_FIDO2_DEVICE`): authenticator index, path, or product substring
- `transport` / `-t, --transport` (`AGE_PLUGIN_FIDO2_TRANSPORT`): `auto`, `hid`, or `nfc`
- `rp` / `--rp` (`AGE_PLUGIN_FIDO2_RP`): Relying Party ID (default `age-plugin-fido2`)
