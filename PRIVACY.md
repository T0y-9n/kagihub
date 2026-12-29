# Privacy

[First page](README.md) · [日本語](PRIVACY.ja.md)

> The statements here were checked by reading the code on 2026-12-26.

**The app does not collect usage records or advertising data.** It has no feature that sends anything to a server run by the author.

## When the app connects to the outside

| When | To | What is sent | How to stop it |
|---|---|---|---|
| Once a day while the vault is open | Have I Been Pwned | Nothing. It receives a list of breached sites | Turn it off in the settings |
| Also once a day | 2fa.directory | Nothing. It receives a list of sites that support two-factor authentication | Turn it off in the settings |
| Once a day while the vault is open | GitHub | Nothing, not even your version number. It receives the latest version number | Turn it off in the settings, under "About this app" |
| When you check passwords under "Exposed passwords" | Have I Been Pwned | The first 5 characters of a converted form (SHA-1) of the password | Do not run the check |
| When you check an email address for breaches | Have I Been Pwned | The email address itself | Off from the start |
| When you install the app (only on a PC without the WebView2 screen component) | Microsoft | The request to download the component | Install WebView2 beforehand |
| When you read a My Number card with an iPhone | The share-link storage you name | An encrypted request and answer. The PIN is not sent | Use a card reader |
| When you set up sync | The server you provide | See "If you use sync" below | Do not set it up |
| When you create a share link | The storage you name | The encrypted contents, the expiry and how many times it can be opened | Do not create one |

Each of these can see the IP address you connect from.

There are also features that connect to other apps and company systems. They do not communicate until you register the other side yourself.

When you check an email address for breaches, the Have I Been Pwned API key you obtained is sent too.

## If you use sync

The contents of items are encrypted before they are sent. The server's administrator can see:

- The name of the company or organization
- Users' email addresses, display names and roles
- Device names and types, and when they were registered
- When and from which device an update was made, and the size of the data
- Which devices and signing keys were revoked and when, and the public keys used to check signatures
- When a user was suspended or reactivated, and by whom
- The progress of adding a device: its name, public key and times
- For autofill-only shares: who shared with whom, and when (PHP version only)
- For wrong keys: the address they came from. The Node version keeps it in memory; the PHP version stores it in the database in a converted form (SHA-256) from which the address can be worked out

In an organization, the Owner can do more than the server's administrator. See ["When an organization uses it"](SECURITY.md#when-an-organization-uses-it).

## Main things kept on the PC without encryption

| Item | Contents |
|---|---|
| Vault details | Vault and user numbers, roles, update counts and times |
| Settings | Auto-lock time, screen widths and so on |
| Location of the key file | Only if you let the app remember it. The contents of the key file are not copied |
| Record of passkeys that could not be used | Time and reason only, latest 20. Site names are not kept |
| Environment variables | Only if you register an item as a Windows environment variable. The value goes into Windows as it is, and software running with your permissions can read it |
| Start-up timing | The last 30 starts. No vault contents |
| List of passkeys | Only if you register the app as a Windows passkey provider. Site names and user names are given to Windows. Private keys are not |
| List of connected apps | Only when you connect one. The app's name, location and the time you approved it. Kept in `.key-vault-broker` in your user folder |
| Record of the connection | Starts and reasons for failure of the connecting part. For a failed signature, only the time, a number and the reason |

## Removing your data

Whether the vault stays or goes depends on what you choose when you uninstall the app. The steps, and what is left afterwards, are in ["Uninstall the app"](GUIDE.md#uninstall-the-app). If you used sync, the data on the server stays there after you uninstall.
