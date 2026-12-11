# keyz

A tiny macOS menu bar app for managing passwords and API keys in your **login keychain**. It also keeps **encrypted backups in iCloud Drive**.

- 🔑 Menu bar icon: copy any starred key to the clipboard in one click
- 🪟 Manager window: search, add, edit, reveal, copy and delete keys
- 👆 Touch ID or your Mac password before any secret is shown, copied, changed or deleted
- ☁️ Encrypted backup to iCloud Drive each time a key changes
- Runs at login; no Xcode or Swift needed. One Python file plus a few pinned dependencies.

> **Security:** see [Security model](#security-model) for what keyz protects against, how, and what it can't protect against. No software can honestly be called "categorically secure"; this section states exactly what was reviewed and tested.

---

## Requirements

- macOS (uses the built-in `/usr/bin/security` command)
- Python 3.9 or newer (`python3 --version`); for example, `brew install python`
- iCloud Drive turned on, if you want backups

## Install

```bash
git clone https://github.com/jmejay/keyz.git
cd keyz
./install.sh
```

`install.sh`:

1. Creates a local virtual environment in `.venv/` and installs the exact dependency versions listed in `requirements.txt` (prebuilt packages only): [`rumps`](https://github.com/jaredks/rumps) for the menu bar, [`cryptography`](https://cryptography.io) for backups, and PyObjC for Touch ID and the window.
2. Adds a login item (`~/Library/LaunchAgents/com.local.keyz.plist`) so keyz starts every time you log in, and restarts it if it crashes.
3. Starts keyz. A 🔑 appears in your menu bar.

Run `./install.sh` again after you update or move the folder.

## Uninstall

```bash
./uninstall.sh          # removes the login item and stops keyz
```

Your keychain items, backups and the folder itself are left untouched. Delete them yourself if you want to (see [Files keyz creates](#files-keyz-creates)).

---

## User guide

### The menu

| Item | What it does |
|---|---|
| **Open keyz…** | Opens the manager window |
| **Copy key ▸** | Lists keys created in keyz plus any you've starred. Click one, confirm with Touch ID, and the value is copied; the icon flashes ✅ |
| **iCloud backup ▸** | Set up, back up now, show backups in Finder, change passphrase, restore |
| **Refresh** | Reloads the list right away (it also refreshes on its own) |
| **Lock now** | Signs out the manager, closes its window and forgets your Touch ID approval |
| **Quit keyz** | Stops keyz until your next login |

### The manager window

- **Search** by service, account or label.
- **+ New key**: enter a *service* (the key's name, e.g. `openai-api`), an optional *account* (e.g. `prod`) and the secret. Keys created here are tagged `keyz`. ⌘V works for pasting.
- **Reveal / Copy / Edit / Delete** on each row.
  - All four ask for **Touch ID or your Mac password**. One approval covers Reveal, Copy and Save for any key for 2 minutes. Delete always asks.
  - Revealed values hide themselves after 30 seconds.
  - Edit changes the value only. To rename a key, create a new one and delete the old one.
- **☆ / ★**: star a key to add it to the menu bar's Copy list. This works for any item, including ones created by other apps.
- **"only menu items"** filter: shows just starred and keyz-created keys.

The manager signs itself out after **10 minutes idle** and whenever your **screen locks**. To get back in, choose **Open keyz…** again.

**Items created by other apps:** the first time you reveal or copy one, macOS asks whether `security` may access it.
- Choose **Allow** for a one-off.
- **Always Allow** stops the questions, but it also lets *any* program running as you read that item through the `security` tool without asking. Use it only for low-value items.

### Encrypted iCloud backups

**Set up:** 🔑 → **iCloud backup** → **Set up encrypted backup…** → confirm with Touch ID → choose a passphrase (12+ characters).

> ⚠️ **keyz does not store your passphrase**, on your Mac or anywhere else. Keep it on paper or in another password manager. Without it, **the backups can't be opened**.

From the passphrase, keyz derives a key pair and keeps only the **public** half on your Mac. Backups are encrypted to that public key, so they run automatically without needing any secret. Only your passphrase can decrypt them.

**Upgrading from an older keyz** (which kept the passphrase in your keychain): keyz switches to the new scheme on its own, using the same passphrase. Then choose 🔑 → **iCloud backup** → **⚠️ Finish backup upgrade…**. It shows your passphrase (after Touch ID) so you can save it, and removes it from your Mac only once you confirm.

**How it works:**

1. Every 10 seconds keyz checks whether any keyz-created key was added, edited or deleted. It compares names and modified times only and never reads secrets for this check.
2. When something changed (or no backup exists yet), it encrypts all keyz-created keys and writes `keyz-YYYY-MM-DD-HHMMSS.keyzbak` to `iCloud Drive/keyz-backups/`.
3. macOS syncs that folder to iCloud like any other file. The newest **30** backups are kept.

**What's backed up:** keys created in keyz (service, account, label, value). Starred items from other apps are **not** included.

**Restore** (same Mac or a new one):

1. Install keyz (see above) and let iCloud Drive finish syncing.
2. 🔑 → **iCloud backup** → **Restore from backup…** → confirm with Touch ID → pick a file → enter its passphrase.
3. keyz lists every key it will **add** or **overwrite** (names only). Choose **Restore** to go ahead.

The backup is checked in full before anything is written: if any entry is invalid, nothing is restored. Backups made by older versions of keyz restore the same way.

**Changing the passphrase** needs Touch ID and affects new backups only. Older files still need the passphrase they were made with.

### Command line

```bash
.venv/bin/python keyz.py                    # menu bar app (what the login item runs)
.venv/bin/python keyz.py --backup           # make a backup now
.venv/bin/python keyz.py --restore FILE     # restore a .keyzbak file (asks for the passphrase, shows what changes)
.venv/bin/python keyz.py --web              # manager in your browser instead of a window, no menu bar
```

`--web` mode is weaker than the menu bar app: browser extensions can see the page, and there's no screen-lock sign-out (the 10-minute idle sign-out still applies). Prefer the menu bar app.

---

## Security model

keyz is designed for **one person on their own Mac**. It is a small, readable tool, not an audited product. Below is what it defends against, how, and what it can't defend against.

### What it protects against

| Threat | Protection |
|---|---|
| **Someone at your unlocked Mac, using keyz** | Revealing, copying, saving and deleting keys, changing the backup passphrase and restoring all need **Touch ID or your Mac password**. One approval covers reveal, copy and save of any key for 2 min; delete, passphrase and restore always ask. **Lock now**, screen lock and 10 min idle all sign you out. *This guards the keyz app only; see "What it can't protect against".* |
| **Someone at your unlocked Mac, going after your backups** | Your backup passphrase is **not stored on the Mac**. Backups are encrypted to a public key (X25519), so nothing on the Mac can decrypt them. |
| **Browser extensions** | The manager runs in its own native window, not your browser. That window uses a private, in-memory web view that saves nothing to disk and won't load any other site. |
| **Other websites in your browser** | The local server only accepts requests that carry its exact `127.0.0.1:<port>` Host header (blocks DNS rebinding) and no foreign `Origin`. Requests also need a JSON content type, a custom header and the session token, which together block cross-site requests. |
| **Browser history / leaked URLs** | URLs only ever carry a **single-use, 60-second sign-in code**. The session token is kept only in that window's memory and is replaced on every lock. A stolen URL or browser profile can't reach your keys. |
| **Other users on the same Mac** | The server only answers on `127.0.0.1` and needs the session token. Files keyz writes are readable only by you (mode 600), and its log lives in your own `~/Library/Logs`. |
| **Someone who gets your iCloud backups** | Each file is encrypted with AES-256-GCM, using a one-time key agreed between a fresh X25519 key and your backup public key (HKDF-SHA256). The private key is derived from your passphrase with scrypt (N=2¹⁷, r=8, p=1, 128 MB of memory per guess). Names and values are never stored in plain text. |
| **Tampered or crafted backup files** | The header and contents are authenticated, so any change is rejected. Out-of-range settings (which could exhaust memory) are rejected. Every entry is checked before anything is written, you see a list of what will be added or overwritten, and a backup can't overwrite keyz's own internal items. |
| **Injection into the `security` tool** | Values are passed over stdin with strict quoting, not as command-line arguments, so they don't show up in `ps`. Each command is capped at 3,500 bytes so it can't overflow `security`'s line buffer and run as a second command. Control characters, line breaks and NUL bytes are refused. |
| **Acting on the wrong key** | Lookups always match service **and** account exactly. Items with no account are double-checked, and ambiguous ones are refused. |
| **Malicious page content (XSS)** | All text is escaped. The page runs under a strict Content Security Policy (per-response nonce, no inline handlers, `default-src 'none'`), with `nosniff`, `no-referrer`, `frame-ancestors 'none'` and `no-store`. |
| **Clipboard snooping** | Copied secrets stay on this Mac (no Universal Clipboard) and are marked *concealed* and *transient*, so clipboard managers skip them. They're cleared after 30 s unless you've copied something else. |
| **Supply chain** | Dependencies are pinned to exact versions and installed only as prebuilt packages. keyz itself makes no network requests and has no telemetry. |

### What it can't protect against

- **Anyone with your unlocked Mac, or malware running as you, reading keys directly.** Keys saved through Apple's `security` command-line tool can be read by any program that calls `security` (including someone typing in Terminal) without a prompt. That's how macOS treats that tool. keyz's Touch ID check guards the keyz app, not the keychain item. **Lock your Mac when you step away.** Your backups stay safe either way, because the passphrase isn't on the Mac.
- **"Always Allow" on other apps' items** gives the same unprompted access to that item (see the user guide).
- **A weak or reused backup passphrase.** The encryption is only as strong as the passphrase. Use a long, unique one.
- **Backup metadata.** File names show when backups were made, and file sizes roughly show how much data they hold.
- **Pinned isn't hash-verified.** Dependencies are pinned to exact versions, but downloads aren't checked against known file hashes. `rumps` (the menu bar library) is no longer actively maintained.
- **Swapped public key.** Someone with access to your unlocked Mac could replace the backup public key with their own, so that *future* backups open with their passphrase. Doing that gives them nothing they couldn't already read from Terminal, and existing backups are unaffected.

### What was tested

An automated test suite (`tests/security_test.py`, 78 checks) covers:
- secrets with quotes, backslashes, tabs, emoji and hex-like values, which all save and read back exactly
- exact item matching
- input validation, including a command-injection attempt through an over-long secret
- wrong-passphrase, tampered, swapped-key and crafted backups
- old-format backups and the upgrade path
- the restore safeguards
- every web-server rejection path (Host, Origin, content type, token, single-use and expired codes, oversized bodies)
- the Touch ID gate (approved, denied, the 2-minute grace and actions that always ask)
- lock and idle sign-out
- clipboard auto-clear
- file permissions

The manager page was also loaded in a real browser engine with zero Content Security Policy violations.

An independent code review then found an injection bug (over-long secrets could run a second `security` command), broken row buttons, and the unlocked-Mac gap above, plus several smaller issues. All are fixed except that gap, which is now documented instead.

## Files keyz creates

| Path | Contents |
|---|---|
| Login keychain | Your keys (older keyz versions also stored `keyz-backup-passphrase`; see the upgrade note) |
| `~/Library/Mobile Documents/com~apple~CloudDocs/keyz-backups/` | Encrypted `.keyzbak` backups |
| `~/Library/Application Support/keyz/backup-key.json` | Backup **public** key and scrypt salt (no secrets) |
| `~/Library/Application Support/keyz/favourites.json` | Starred items (service and account names only, no secrets) |
| `~/Library/Application Support/keyz/backup-state.json` | Hash used to detect changes (no secrets) |
| `~/Library/LaunchAgents/com.local.keyz.plist` | Login item |
| `~/Library/Logs/keyz.log` | Error log (never contains secrets or tokens) |

## Limitations

- Manages **generic passwords** in the login keychain (not internet passwords, certificates or iCloud Keychain–only items).
- Values can't contain line breaks or NUL bytes, and a key's value plus its names must stay under about 3 KB.
- Items created by other apps with no account can be revealed and copied, but not edited, and deleted only if their service name is unique.
- Backups only run while you're logged in.
- Two edits to the same key within the same second look like one change to the backup check.
