# How to use it

[First page](README.md) · [日本語](GUIDE.ja.md)

Download the installer from the [GitHub releases page](https://github.com/T0y-9n/kagihub/releases).

## Create a vault

1. Open the app and choose "Create a new vault".
2. Choose a vault passphrase and enter it twice. It needs at least 12 characters.
3. Draw freely on the pad, then press "Create and save key file".
4. Press "Print a recovery sheet in case you lose your key file" and print it.
5. Under "Choose the saved key file to confirm", pick the file you just saved.
6. Press "Create vault". The vault opens.

Keep the key file and the recovery sheet somewhere other than where you keep the passphrase.

## Add and use items

1. Choose "Personal vault" and add an item with the add button. Only the title is required.
2. Pick an item in the list to see its contents on the right. The password is hidden; you can copy it or show it.
3. A copied password is cleared from the clipboard after 30 seconds. You can change the time in the settings.

## Lock and unlock

- The vault locks after 5 minutes without use. You can choose 1, 5, 15 or 30 minutes.
- It also locks when the PC is locked or goes to sleep. You can turn this off.
- To unlock, enter the vault passphrase and choose the key file. The app can remember where the key file is.

## Use it in a browser

The extension comes with the app. It is not in the browser stores, so load it in developer mode in Chrome or Edge.

1. On the browser's extensions page, turn on developer mode.
2. Choose "Load unpacked" and pick the extension folder that was installed with the app. Its location is shown on the "Connect autofill" screen.
3. Open the vault and follow the steps on that screen.

Login forms can be filled only while the vault is open.

## Use passkeys

This works on Windows 11 version 24H2 or later. While the installer is unsigned, you first need to turn on Developer Mode in Windows settings, under "System" and then "For developers".

1. In the security settings, open "Windows passkeys" and turn on "Use KagiHub in the Windows passkey screen".
2. When you create a passkey on a site, choose KagiHub on the Windows screen. The passkey goes into your personal vault.
3. From then on, choose KagiHub the same way to sign in. If the vault is locked, you are asked to open it.

Sites differ in how they support passkeys. We have not checked every site.

## Open the vault with a My Number card (Japan)

This is offered only while the app is shown in Japanese, because the card is issued only in Japan. If you switch the app to another language, the card's registration is kept but its buttons are hidden. Open the vault another way and switch back to Japanese to use the card again.

You need a card reader and the 4-digit PIN of the user authentication certificate. Register the card in the security settings.

- Three wrong PINs in a row lock the card, and you have to visit your municipal office to reset it.
- It works only for the Windows user who registered it. Register again when you change PCs.
- Register again after renewing the certificate, too.
- If you lose the card, you can still open the vault with the passphrase and key file.

## Move from other software

On the import screen, choose the file exported from the other software. It is read on your PC only and is not sent anywhere.

An exported CSV or JSON file contains your passwords as they are. Once you have checked the import, delete the file and do not leave it in the Recycle Bin.

## Back up

- "Backup" saves a `.kvault` file. It stays encrypted.
- To restore, choose "Restore from backup" on the first screen. You need the vault passphrase and key file from the time of the backup.
- After important changes, put a copy on another drive or a USB stick as well. A copy on the same PC is lost if the PC breaks.

## Uninstall the app

**First put a backup and a copy of the key file somewhere outside the PC.**

Remove KagiHub from "Apps" in Windows settings. The uninstall screen offers a choice called "Delete the application data".

- **If you tick it, the vault on this PC is deleted too.** Without a backup it cannot be brought back.
- If you leave it unticked, the vault stays.

To clear away the vault as well, first turn off "Unlock with Windows Hello" and "Windows passkeys" in the app's settings, and unregister any items you registered as environment variables.

Even if you tick the box, these may remain. Delete them by hand if you do not need them.

| What remains | Where |
|---|---|
| Files used to pass autofill and passkey requests | `%APPDATA%\Key Vault` |
| Settings of the command-line tool | `%LOCALAPPDATA%\Key Vault` |
| Records of connected apps | `%USERPROFILE%\.key-vault-broker` |
| What you saved yourself | Key files, backups and exported files |

`Key Vault` and `.key-vault-broker` are the app's earlier name, still used for these folders.

We removed the app on a clean Windows 11 without choosing to delete the data: the app was gone, and the folder that holds the vault stayed. We have not yet tried removing it with the box ticked. The table comes from reading how the installer is built.

## When something goes wrong

| Situation | What to do |
|---|---|
| You lost the key file | Recreate it from the QR code or the 23 groups of characters on the recovery sheet |
| You forgot the vault passphrase | If a card, Windows Hello, a security key or an emergency access code is registered, you can open the vault on that PC. Otherwise it cannot be opened |
| You are changing PCs | Choose "Restore from backup" on the new PC |
| The vault looks empty | Do not create a new one. Try "Restore from backup" |
