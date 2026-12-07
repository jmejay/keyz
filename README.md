# keyz

A tiny macOS menu bar app for managing passwords and API keys in your **login keychain**. It also keeps **encrypted backups in iCloud Drive**.

- 🔑 Menu bar icon: copy any starred key to the clipboard in one click
- 🖥 Browser-based manager on `localhost`: search, add, edit, reveal, copy and delete keys
- ☁️ Encrypted backup to iCloud Drive each time a key changes
- Runs at login; no Xcode or Swift needed. One Python file plus two small dependencies.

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

1. Creates a local virtual environment in `.venv/` and installs [`rumps`](https://github.com/jaredks/rumps) (menu bar) and [`cryptography`](https://cryptography.io) (backups).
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
| **Open keyz…** | Opens the full manager in your browser |
| **Copy key ▸** | Lists keys created in keyz plus any you've starred. Click one to copy its value; the icon flashes ✅ |
| **iCloud backup ▸** | Set up, back up now, show backups in Finder, change passphrase, restore |
| **Refresh** | Reloads the list right away (it also refreshes on its own) |
| **Quit keyz** | Stops keyz until your next login |

### The manager (browser)

- **Search** by service, account or label.
- **+ New key**: enter a *service* (the key's name, e.g. `openai-api`), an optional *account* (e.g. `prod`) and the secret. Keys created here are tagged `keyz`.
- **Reveal / Copy / Edit / Delete** on each row. Edit changes the value only. To rename a key, create a new one and delete the old one.
- **☆ / ★**: star a key to add it to the menu bar's Copy list. This works for any item, including ones created by other apps.
- **"only menu items"** filter: shows just starred and keyz-created keys.

The first time you reveal or copy an item created by *another* app, macOS asks whether `security` may access it. Choose **Always Allow** so it doesn't ask again.

### Encrypted iCloud backups

**Set up:** 🔑 → **iCloud backup** → **Set up encrypted backup…** → choose a passphrase (12+ characters).

> ⚠️ **Store the passphrase somewhere else too**, on paper or in another password manager. keyz keeps it in your keychain so backups can run without asking you. If you lose the Mac and don't have the passphrase, **the backups can't be opened**.

**How it works:**

1. Every 10 seconds keyz checks whether any keyz-created key was added, edited or deleted. It compares names and modified times only and never reads secrets for this check.
2. When something changed (or no backup exists yet), it encrypts all keyz-created keys and writes `keyz-YYYY-MM-DD-HHMMSS.keyzbak` to `iCloud Drive/keyz-backups/`.
3. macOS syncs that folder to iCloud like any other file. The newest **30** backups are kept.

**What's backed up:** keys created in keyz (service, account, label, value). Starred items from other apps and the backup passphrase are **not** included.

**Encryption:** AES-256-GCM with a key derived from your passphrase using scrypt (N=2¹⁷, r=8, p=1), with a random salt and nonce per file. The file header is authenticated, so a tampered or corrupted file is rejected rather than restored wrongly. iCloud only ever stores encrypted data.

**Restore** (same Mac or a new one):

1. Install keyz (see above) and let iCloud Drive finish syncing.
2. 🔑 → **iCloud backup** → **Restore from backup…** → pick a file → enter its passphrase → **Restore**.

Keys in the backup are added to your keychain. Any existing key with the same service and account is **overwritten**.

**Changing the passphrase** affects new backups only. Older files still need the passphrase they were made with.

### Command line

```bash
.venv/bin/python keyz.py                    # menu bar app (what the login item runs)
.venv/bin/python keyz.py --backup           # make a backup now
.venv/bin/python keyz.py --restore FILE     # restore a .keyzbak file (asks for the passphrase)
python3 keyz.py --web                       # browser manager only; no dependencies, no menu bar
```

---

## Security model

- **Secrets stay in the macOS keychain.** keyz stores no secrets of its own; it uses Apple's `security` tool to read and write them.
- **Local only.** The manager's web server listens on `127.0.0.1` on a random port. Every API request needs a random token created fresh each time keyz starts, and requests with any other `Host` header are refused (blocks DNS rebinding). Pages are served with `no-store`, `X-Frame-Options: DENY` and a strict Content Security Policy.
- **Secrets stay out of `ps`.** Values are passed to `security` over stdin, not as command-line arguments.
- **Clipboard:** copied values stay on the clipboard until you copy something else. If you use Universal Clipboard, your other Apple devices can receive them too.
- **No telemetry or network access** apart from macOS's own iCloud Drive sync of the backup folder.

## Files keyz creates

| Path | Contents |
|---|---|
| Login keychain | Your keys, plus `keyz-backup-passphrase` once backups are set up |
| `~/Library/Mobile Documents/com~apple~CloudDocs/keyz-backups/` | Encrypted `.keyzbak` backups |
| `~/Library/Application Support/keyz/favourites.json` | Starred items (service and account names only, no secrets) |
| `~/Library/Application Support/keyz/backup-state.json` | Hash used to detect changes (no secrets) |
| `~/Library/LaunchAgents/com.local.keyz.plist` | Login item |
| `/tmp/keyz.log` | Error log |

## Limitations

- Manages **generic passwords** in the login keychain (not internet passwords, certificates or iCloud Keychain–only items).
- Values can't contain line breaks.
- Backups only run while you're logged in.
- Two edits to the same key within the same second look like one change to the backup check.
