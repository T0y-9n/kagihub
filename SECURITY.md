# How it protects your data, and its limits

[First page](README.md) · [日本語](SECURITY.ja.md)

> The statements here were checked by reading the code on 2026-12-26. No outside expert has audited the app.

## Vault keys

Opening a vault takes both the **vault passphrase** and the **key file**. One without the other does not open it. Other ways in work only if you register them yourself (see "When you add another way in" below).

| Step | What is used |
|---|---|
| Turning the passphrase into a key | Argon2id. New vaults use 64 MiB of memory and 3 passes |
| Combining it with the key file | HKDF-SHA-256, giving a 256-bit key |
| Encrypting the contents | AES-256-GCM. Altered data does not open |

- Vaults with settings that are too weak (under 19 MiB of memory, or fewer than 2 passes) are refused.
- The key that encrypts the contents is random. It is not derived from the passphrase.
- What is stored on the device is the encrypted contents.

## What it protects against

- Someone who steals a backup file cannot read it without both the passphrase and the key file.
- The same goes for files stolen from the PC. If you registered another way in, keep the card, security key or emergency access code from being taken along with them.
- With sync, the contents are encrypted before they are sent. The server's administrator cannot read the contents of your items either.
- A copied password is marked to stay out of Windows clipboard history and cloud sync, and is cleared after 30 seconds by default, and when you quit the app. It cannot be cleared if the app crashes or the PC loses power.
- By default the window does not appear in screenshots, recordings or screen sharing.
- The browser extension does not fill in a site whose address does not match the entry. It does fill in addresses you registered as belonging to the same company.

## What it does not protect against

- **Someone taking over the PC while the vault is open.** Malware running with your permissions may be able to read the screen, your typing and the open contents. We cannot guarantee that no trace stays in memory after locking.
- **A weak passphrase stolen together with the key file.** It may be found by trying many guesses.
- **Losing the passphrase or the key file with no other way in.** The author has no back door.
- **Other software that records what you copy.** Software that ignores the marks cannot be stopped.
- **Someone photographing the screen.**
- **A fake site you type into yourself.** The extension checks the address, but nothing can stop copying by hand.

- **Filling in a page on your local network that is not encrypted (http).** For local addresses only, the extension fills in after you confirm. Someone on the same network may be able to read it.
- **Telling apart the sites where you enter a card or an address.** Unlike logins, card and personal-detail items are not checked against a registered address. Look at the site's address yourself before you fill them in.

## When an organization uses it

A vault synced through a server belongs to an organization with one Owner. The server's administrator cannot read the contents of items, but **the Owner can open the personal vaults of the staff they invited**. The vault key is also wrapped with the organization's management key, so that work can be handed over and vaults recovered. "Personal" means that other staff cannot see it, not that the Owner cannot.

The Owner can also suspend and reactivate staff, and revoke their devices. A revoked device can no longer sync, but the server cannot erase what is already stored on it.

Tell staff this before you invite them. Private logins belong in a separate vault that is not synced with the organization.

## When you add another way in

Each of these wraps the vault key in another form and keeps it on this PC. It is more convenient, and it is also one more way to open the vault. None is registered at first.

**My Number card (Japan)**

- It is offered only while the app is shown in Japanese. Switching the language hides the card's buttons; it does not remove the registration.
- The card makes a signature, and that signature wraps the vault key. The private key never leaves the card.
- The wrapped key is also protected by Windows (DPAPI), so a copy does not work on another PC.
- The app does not read the 12-digit individual number, and it does not ask whether the certificate is still valid.
- Anyone who has both the card and its PIN can open the vault as the Windows user who registered it. If you lose the card, remove its registration in the settings.

**Windows Hello**

- Every use asks for your face, fingerprint or PIN.
- Anyone who knows the PIN can open the vault. Do not share a PIN with family or colleagues.

**Security keys (YubiKey 5 and others)**

- You touch the key and enter its PIN. The vault key is wrapped with a value only that one key can produce.

**Emergency access code**

- A spare key on paper that you leave with someone you trust. This random 160-bit code opens the vault on this PC, without the key file.
- Anyone who sees the code can open the vault. When it is used, a notice appears on the opened screen and the time is kept.

## When you connect other apps or an AI

- The connection point listens only inside this PC (127.0.0.1). Other PCs cannot reach it.
- An app that connects for the first time cannot be used until you approve it on the vault's screen. You can withdraw the approval at any time.
- When the app can show a number, the same six digits appear on both screens. Do not approve it if they differ. When the app cannot show one, the screen says so.
- The tools for AI do not return values such as passwords. When an AI asks for a login to be filled in, it waits for your approval.
- The `kv get` command prints the value you approved as it is. If you let an AI use `kv get`, the AI sees that value too.
- Approval protects you from apps and AI tools that ask the way they should. An AI that you let run commands or control the screen on your PC can do what you can do, including approving.

## Share links

- The contents are encrypted on the PC before they are sent to the storage. The key that opens them comes after the # in the link and is not sent to the storage. The storage does serve the page that opens the link, so whoever runs it could change that page and read the contents. Use storage you trust.
- Anyone who gets the link can open it within its expiry and number of views. It is safer to add a passphrase and pass it on by a different route from the link.

## Passkeys

The private key of a passkey is encrypted and stored in the vault like any other item. Unlike a security key, software handles the key while the vault is open. For the sites that matter most, consider a separate security key.

## Updates

The public version only tells you that a new version is out. It does not install it. Once a day while the vault is open, it looks up the latest version number on GitHub. The notice opens only the official page built into the app. You can turn it off in the settings.

Installing updates from inside the app is closed in the public version. Where it is used, updates are checked against a public key built into the app, and updates that do not match or go back to an older version are refused.

## Autofill-only sharing

KagiHub does not show the value to the person who receives an autofill-only share. It is still typed into a page on their PC, so they can read it there. Use it to keep a password out of sight, not to keep it from someone you do not trust.

## Reporting a weakness

Please do not write about it in a public issue. Open the [Security tab on GitHub](https://github.com/T0y-9n/kagihub/security) and choose "Report a vulnerability". What you send there is not shown to the public.

Tell us the app version, what you did and what happened. Never send your own passwords, key file or vault.
