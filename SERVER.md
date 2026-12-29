# Sync through your own server

[First page](README.md) · [日本語](SERVER.ja.md)

The server files are not in the installer. They are in the [source code](https://github.com/T0y-9n/kagihub): `server/` and `deploy/` for the Node version, `xserver/` for the PHP version.

You do not need a server to use KagiHub on one PC. Set one up only if you want the same vault on several devices.

There is no server run by the publisher. The app sends nothing to a sync server until you enter the address of yours. What the server's administrator can see is listed under [Privacy](PRIVACY.md).

## Choose a server

| | Runs on | Stores data in |
|---|---|---|
| Node version (`server/`, with `deploy/`) | A PC, NAS or cloud machine with Docker | A SQLite file |
| PHP version (`xserver/`) | Ordinary web hosting. It is not tied to one hosting company | MariaDB 10.2.3 or later. MySQL does not work |

Both need a domain name and HTTPS. Autofill-only sharing works only with the PHP version. It hides the value in KagiHub, but the person it is filled for can still read it from the page. See [Security](SECURITY.md).

Folder names such as `xserver`, `key-vault-…` and `nas-authoritative` are historical. They do not tie you to a hosting company or a type of machine.

## What you need

| For | You need |
|---|---|
| Both | A domain name, and an HTTPS certificate for it. The API must sit directly under the domain, at `/api`. An address such as `https://example.com/kagihub/api` does not work; if the domain already has another use, create a subdomain |
| Node version | Docker with Docker Compose (the `docker compose` command), and a reverse proxy that handles HTTPS |
| PHP version | PHP 8.3 or later is recommended, because older versions no longer get security fixes or soon will not. It runs on 8.1 or later. It needs the `sodium`, `openssl` and PDO MySQL extensions, both for the web and on the command line. The two can be different versions on the same hosting; check with `php -v` and `php -m` |
| PHP version | SSH access, because the setup is run as a command |
| PHP version | MariaDB 10.2.3 or later (we checked with 10.11). The setup stops before it creates anything if it finds MySQL |

## 1. Create the setup file in the app

1. Open the vault, switch the view to "Details", and open "Sync settings".
2. Choose "Create a server for the first time". Enter the sync URL, for example `https://vault.example.com/api`, and the other fields.
3. Press "Create setup file". Then use "Save JSON" (PHP version) or "Copy server settings" (Node version).

The setup file contains a device token. Do not put it in a public folder or send it to anyone.

## 2a. Node version

1. Copy the `server` and `deploy` folders to the machine, keeping them side by side.
2. In `deploy`, copy `.env.example` to `.env`. Delete its `KV_ALLOWED_ORIGINS` line and every line that starts with `KV_BOOTSTRAP_`, then paste the copied server settings at the end.
3. Let only the administrator read `.env`.
4. In `deploy`, start the server:

   ```text
   docker compose --profile nas-authoritative up -d --build key-vault-sync
   ```

5. It listens on `127.0.0.1:8787`. Set your reverse proxy (Caddy, nginx or the one in your NAS) to pass `https://vault.example.com/api/` to it without changing the path. The proxy must also add the visitor's address to the `X-Forwarded-For` header. Caddy does this by itself; in nginx, write `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.

`KV_TRUST_PROXY` in `.env` tells the server whose `X-Forwarded-For` to believe. It is used to slow down whoever keeps sending wrong keys.

| Value | Meaning |
|---|---|
| `1` (in the example file) | One proxy in front of the server. With two in a row, write `2` |
| `127.0.0.1,172.16.0.0/12` | Only proxies at these addresses |
| `false` | No proxy. The header is ignored |
| `true` | Believes everything in the header, including what the visitor wrote. Kept for existing setups; prefer a number |

## 2b. PHP version

Set PHP's `post_max_size` to at least `32M`.

1. Create a database and a database user that can use only that database.
2. Put the `xserver` folder **outside** the public folder, for example at `/home/example/key-vault-server`.
3. Copy `config.example.php` to `config.local.php` in the same folder. Enter the database details, and set `allowed_origins` to `['https://tauri.localhost']`. That is the address the Windows app uses for its own pages.
4. In the public folder of the domain, create `api`. From `xserver/deploy` (not the `deploy` folder of the Node version), put `.htaccess` there, and `api-index.php.example` renamed to `index.php`. Change the path inside `index.php` to where you put the folder in step 2.
5. Upload the setup file outside the public folder. Connect with SSH, move to the folder from step 2, and run this once:

   ```text
   cd /home/example/key-vault-server
   php bin/install.php /home/example/bootstrap.json
   ```

## 3. Connect

1. Open `https://vault.example.com/api/v1/health` in a browser. It should show `"status":"ok"`.
2. Go back to the app and press "Connect to server and sync". If you closed the screen, choose the saved setup file with "Load an existing setup file".
3. Wait for the message that the initial connection credentials have been replaced. The setup file no longer works after that.
4. Delete the setup file from the PC and the server. For the Node version, also delete the lines that start with `KV_BOOTSTRAP_` from `.env` and recreate the container:

   ```text
   docker compose --profile nas-authoritative up -d --force-recreate key-vault-sync
   ```

The app keeps the server address and the device token on the PC, encrypted with the key of your personal vault.

## Keep it safe

- Back up the server's data as well. The Node version keeps it in the Docker volume `key-vault-data`; the PHP version keeps it in the database.
- To use the web version of KagiHub too, add its address to the allowed origins (`KV_ALLOWED_ORIGINS`, separated by commas, or `allowed_origins`). A wildcard is not accepted.

## When something goes wrong

The server's records show the request number, the kind of error and the place in the code. They do not contain keys or the contents of your vault.

- Node version: in `deploy`, run `docker compose --profile nas-authoritative logs key-vault-sync`.
- PHP version: look at the PHP error log of your hosting. The commands in `bin` show the reason on the screen.

| What you see | What to check |
|---|---|
| `/api/v1/health` does not open | Node version: whether the container is running, and whether the proxy passes `/api/` without changing the path. PHP version: whether `.htaccess` and `index.php` are in `api` |
| 404 | Whether the API is directly under the domain, at `/api` |
| 500 | The reason in the server's records. In the PHP version, check `config.local.php` first |
| `/health` is fine, but connecting fails (PHP version) | Open `/api/v1/readiness`. It says so if a PHP extension or a table is missing |
| 401 | The key is not accepted. The setup file may already have been used, or the device may have been revoked |
| 403 | The device has no permission for the action. If the message is `Confirmed Owner signing key is required`, the setup file has no signing key in it: create a new setup file with the current version of the app before you set up the server. For a server already in use, see `bind-owner-signing-key` in `xserver/README.md` |
| 429 | Too many wrong keys came from the same address. Wait one minute. If it keeps happening, check that the proxy adds `X-Forwarded-For`; in the PHP version, also enter the proxy's address in `trusted_proxy_addresses` |
| "Initial connection credentials have been replaced" does not appear | Do not delete the setup file yet. Press "Connect to server and sync" again and read the message shown |

## What we checked

On a development PC, we created the setup file, connected and synced with both versions. We have not checked the Docker steps, MySQL, or every hosting company and NAS.
