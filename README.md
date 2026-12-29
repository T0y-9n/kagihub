# KagiHub

[日本語](README.ja.md)

KagiHub is a Windows app that keeps your passwords, passkeys, one-time codes and notes in an encrypted vault on your own PC. You can use it without an account or a server.

![KagiHub’s personal vault with folders, sample logins and the details of a selected item](docs/images/vault.webp)

**[Download KagiHub](https://github.com/T0y-9n/kagihub/releases)** (free of charge)

## What it does

- Keeps IDs, passwords, one-time codes and notes in folders.
- Signs in to supporting sites with passkeys stored in the vault.
- Lets an AI sign in without showing it your ID or password. An AI tool that supports MCP asks, you approve, and KagiHub fills the login form in your browser directly. If the AI can read the page, it may still see what the page shows.
- Opens the vault with Windows Hello (fingerprint, face or PIN), a security key such as the YubiKey 5 series, or a My Number card. You register each one first, after opening the vault with your passphrase and key file. **The My Number card is for Japan only** and is offered only while the app is shown in Japanese.
- Fills login forms through a browser extension.
- Imports from KeePass (.kdbx, XML, CSV), 1Password (.1pux), Bitwarden (JSON), browser CSV files and others.
- Saves backups to a folder you choose, by hand or automatically, still encrypted.
- Syncs several devices through [a server you run yourself](SERVER.md). This is optional.

A My Number card is not itself a passkey for websites. **The card opens the vault, and a passkey stored in the vault signs you in to the site.**

## How the vault is protected

The vault and its backups are encrypted with AES-256-GCM. By default, you open the vault with both your passphrase and your key file. If either is lost and you have no other way in, the author cannot open the vault for you. Malware on your PC may be able to read what you type or see while the vault is open. KagiHub has not had an external security audit.

If you use sync, your server receives encrypted items and can see some metadata. In an organization, the Owner can open the personal vaults of staff they invited. The [security notes](SECURITY.md) and [privacy notes](PRIVACY.md) explain what is protected and what is shared.

## Getting started

1. Open KagiHub and choose **Create a new vault**. Set a vault passphrase of at least 12 characters, then create and save the key file.
2. Print the recovery sheet and keep it and a copy of the key file off the PC, separate from your passphrase. **The sheet restores the key file only.** Select the saved key file to finish creating the vault.
3. Add a login or import an export file. After you verify the import, delete any unencrypted CSV or JSON export. Save an encrypted backup to a separate drive.

## Documents

- [How to use it](GUIDE.md)
- [Sync through your own server](SERVER.md)
- [How it protects your data, and its limits](SECURITY.md)
- [Privacy](PRIVACY.md)
- [Third-party components and licenses](general-edition/THIRD_PARTY.md)

## Supported systems

| | Status |
|---|---|
| Windows 11 (64-bit) | Used for development and checks |
| Windows 10 | Not checked |
| Mac, Linux | No package |
| iPhone and Android apps | Not finished |

Acting as a Windows passkey provider needs Windows 11 version 24H2 or later. While the installer is unsigned, it also needs Developer Mode turned on in Windows.

## Building it yourself

You need Windows 11 (64-bit), Node.js 24 or later, Rust, and the Visual Studio Build Tools with the C++ workload and a Windows SDK.

```powershell
npm ci
npm ci --prefix broker
npm ci --prefix server
npm run build:desktop:public
```

The installer is made in `src-tauri/target/release/bundle/nsis`. The build downloads the Node.js runtime that goes into the app from nodejs.org and checks its hash.

To run the tests:

```powershell
npm run build --prefix broker
npm run build --prefix server
cargo build --manifest-path src-tauri/Cargo.toml --bin key-vault-atomic-replace
npm test
```

## License

KagiHub is licensed under the GNU GPL, version 3 or later. It is free of charge. The source code is at <https://github.com/T0y-9n/kagihub>.

When redistributing KagiHub or a work based on it, provide its source under the same GPL and keep the credit “Based on KagiHub (鍵ハブ) by T0y-9n”. If you modify it, state that you made changes and give the date. Third-party components keep their own licenses. See the [notice](NOTICE.md) and the [full license](LICENSE).

## Distribution and contact

| Item | Status |
|---|---|
| Browser extension | Installed with the app and loaded in developer mode. It is not in the browser stores |
| Downloads and new versions | [GitHub releases](https://github.com/T0y-9n/kagihub/releases). The app tells you when a new version is out, and you install it yourself |
| Sync server files | In the source code (`server/`, `deploy/` and `xserver/`). They are not in the installer |
| Price | Free |
| Questions and bugs | [GitHub issues](https://github.com/T0y-9n/kagihub/issues). Anyone can read them, so never include passwords, key files or vault files |
| Security problems | Report them privately. See [Security](SECURITY.md#reporting-a-weakness) |
| Installer signature | None for now, so Windows may warn about an unknown publisher |
