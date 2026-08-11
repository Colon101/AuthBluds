# AuthBluds Firefox Authenticator Extension

A local-only Firefox extension that stores and generates OTP auth tokens (TOTP + HOTP) as an alternative to Google Authenticator.

## Server Requirement

No 24/7 server is required.

Everything runs locally in the Firefox extension popup and data is stored in `browser.storage.local` on your machine.

## Features

- Live OTP code generation (TOTP and HOTP)
- Current code shown large + next TOTP code shown smaller
- Minimal popup for daily use (codes + gear icon)
- Dedicated manager page for add/import/settings
- Popup can sort tokens for explicitly bound exact HTTPS hostnames
- Manual add/edit/delete token entries
- Favorites and search
- Import standard `otpauth://` payloads
- Import Google Authenticator export payloads (`otpauth-migration://`)
- QR import via camera (when supported by browser)
- Direct QR image upload from the Import panel (for Google export QR screenshots)
- Paste QR images directly from clipboard (`Ctrl+V`)
- Fallback import by pasting QR payload text
- Passphrase-encrypted, authenticated JSON backup export/import

## Install (Temporary in Firefox)

1. Open Firefox.
2. Go to `about:debugging`.
3. Click **This Firefox**.
4. Click **Load Temporary Add-on...**.
5. Select `manifest.json` from this folder.

Popup usage:
- Click the extension icon to view codes.
- Click the gear icon to open the full manager page.

## Build CSS (Tailwind)

```bash
npm install
npm run build:css
```

Tailwind source: `popup/input.css`.
Compiled CSS: `popup/styles.css`.

## Package ZIP

Generate a fresh extension ZIP after any change:

```bash
npm run zip
```

Output files are written to `dist/`:
- `authbluds-firefox-YYYYMMDD-HHMMSS.zip`
- `authbluds-firefox-latest.zip`

## Google Authenticator Migration Import

1. In Google Authenticator, choose account export so it shows a migration QR code.
2. In this extension, click **Import** -> **Upload QR Image** (or **Camera QR**).
3. You can also paste the `otpauth-migration://` payload directly.

## Security Note

Secrets are stored locally in Firefox extension storage in plain form so OTP generation can work offline.
Use OS-level account/device security and avoid running untrusted browser profiles.

Backup exports use a versioned PBKDF2/AES-GCM envelope and require a passphrase of at least 12 characters. The passphrase and derived key are never stored. Older plaintext JSON backups can only be imported after explicitly enabling the unsafe legacy compatibility option and confirming the warning.

Imports are limited to 200 entries and conservative text, decoded-payload, field, and image sizes. Invalid preexisting entries are isolated during load so they cannot prevent valid accounts from generating codes.

Website-aware ordering is opt-in per entry: add one or more exact HTTPS hostnames in the manager. Unbound entries receive no site-based promotion, and related or attacker-controlled suffixes do not match.
