# tb - Termius Backup & Restore

Backup and restore your [Termius](https://termius.com/) hosts, SSH keys, snippets, and settings across machines.

Works on **macOS**, **Windows**, and **Linux**. The backup file (`.tbk`) is portable between all three.

## Install

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/jimmyalcala/termius-backup/master/install.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/jimmyalcala/termius-backup/master/install.ps1 | iex
```

**From source:**

```bash
go install github.com/jimmyalcala/termius-backup@latest
```

## Usage

```bash
tb                            # Backup (auto-named file)
tb my-hosts.tbk               # Backup to specific file
tb restore my-hosts.tbk       # Restore from backup
tb list my-hosts.tbk          # Show backup contents
tb termimus                   # Export a backup Termimus can restore
tb update                     # Update tb to latest version
tb --version                  # Show version
tb help                       # Show help
```

### Example: sync between two machines

```bash
# Machine A
tb

# Copy the .tbk file to Machine B (USB, AirDrop, scp, etc.)

# Machine B (close Termius first!)
tb restore termius-hostname-2026-03-28.tbk

# Open Termius — done.
```

## Moving to Termimus

[Termimus](https://github.com/termimus/termimus-ssh) is an open-source SSH client. `tb termimus` converts your Termius data into a backup file Termimus can restore, including saved passwords and SSH keys.

This needs `tb` 1.1.0 or later. Check with `tb --version` and run `tb update` if yours is older.

### Step by step

1. **Open Termimus once and set a master password.** Termimus encrypts passwords and keys with it, and `tb` needs it to encrypt yours the same way.

2. **Export your Termius data**, on the machine where Termius is installed:

   ```bash
   tb termimus
   ```

   `tb` asks for your Termimus master password and writes `termimus-<hostname>-<date>.json` in the current folder. On macOS the system may ask permission to read the Termius key from the Keychain; allow it.

3. **Restore it in Termimus**: **Settings > Backup & Restore > Choose backup file**, pick the `.json` file, then **Merge**.

4. **Connect.** The first time you connect to each server, Termimus asks you to trust its host key. That is expected, see [Known hosts](#known-hosts).

5. **Delete the `.json` file.** Host names, addresses, and usernames in it are readable.

Termius and Termimus on different machines? See [The master password](#the-master-password).

### Options

```bash
tb termimus                          # From the Termius installed on this machine
tb termimus my-hosts.tbk             # From a .tbk backup (made on any machine)
tb termimus -o my-hosts.json         # Choose the output file
tb termimus --vault termimus.json    # Encrypt for the vault of another Termimus
tb termimus --new-vault              # Encrypt for a new vault, with a password you choose
```

To run it without a prompt, put the master password in the `TERMIMUS_MASTER_PASSWORD` environment variable.

### What is converted

| Termius | Termimus |
| --- | --- |
| Hosts (label, address, port, username, tags, OS) | Hosts |
| Groups, including nested ones | Folders |
| SSH keys | Keychain keys |
| Host passwords and saved identities | Host passwords and Keychain identities |
| Snippets | Snippets |
| Known hosts with an Ed25519 key | Known hosts |

Not converted: port forwarding rules, jump hosts (host chains), proxies, snippet packages, and telnet-only hosts. `tb` tells you when your data has any of these.

Running `tb termimus` again produces the same ids, so restoring a newer export with **Merge** updates your hosts instead of duplicating them.

### The master password

Termimus only imports passwords and keys that were encrypted for the vault receiving them. If the vault does not match, it imports the hosts and skips their passwords and keys. Which vault `tb` uses:

- **Termimus is on the same machine, with a master password set**: `tb` finds its vault and asks for that master password. Restore with **Merge**. Finding the vault needs the `sqlite3` command, which macOS and most Linux systems include. On Windows, or wherever `sqlite3` is missing, use the next option.
- **Termimus is on another machine, or `sqlite3` is missing**: in that Termimus, save a backup with the passphrase field empty (**Settings > Backup & Restore**). Then run `tb termimus --vault that-backup.json` and restore the result with **Merge**.
- **Starting fresh**: `tb termimus --new-vault` asks you to choose a master password. Restore with **Replace All**, which erases what Termimus had, then unlock Termimus with the password you chose.

### Known hosts

Termimus trusts one key per server and asks servers for their Ed25519 key first. Termius usually saved a different type (ECDSA), so `tb` only converts known hosts saved with an Ed25519 key. For the rest, Termimus asks you to trust the server the first time you connect.

### Troubleshooting

- **A connection stops at "Initiating connection..."**: the Termimus vault is locked. This happens right after a **Replace All** restore. Unlock it with your master password, or restart Termimus.
- **Termimus says credentials were skipped**: the backup was encrypted for a different vault. Export again as described in [The master password](#the-master-password).
- **"wrong Termimus master password"**: `tb` checks the password against the vault before writing anything. Use the password that unlocks that Termimus.
- **"could not decrypt ... Termius fields"**: the Termius encryption key does not match the data. Make a new `.tbk` on the machine where Termius works and convert that.
- **A host has no password in Termimus**: Termius had none saved for it. `tb` reports how many hosts are in this case.

## What gets backed up

- Hosts (labels, addresses, ports, credentials)
- SSH keys and identities
- Snippets and scripts
- Groups and folders
- Terminal settings and preferences

## Security

Backup files contain your Termius data **and encryption key**. Treat them like a password export — keep them safe and delete after use.

A Termimus backup made by `tb termimus` keeps passwords and private keys encrypted with your Termimus master password, but host names, addresses, usernames, and snippets are readable. Delete it after restoring.

## Contributing

Contributions are welcome! Here's how you can help:

1. **Fork** the repository
2. **Create a branch** for your feature or fix (`git checkout -b my-feature`)
3. **Commit** your changes (`git commit -m "Add my feature"`)
4. **Push** to your branch (`git push origin my-feature`)
5. **Open a Pull Request**

### Ideas for improvement

- Support for selective backup/restore (e.g., only hosts, only keys)
- Encrypted `.tbk` files with a user-provided password
- Automatic scheduled backups
- Convert port forwarding rules and jump hosts for Termimus
- Better error messages and edge case handling

### Reporting issues

Found a bug or have a suggestion? [Open an issue](https://github.com/jimmyalcala/termius-backup/issues) and include:

- Your OS and version
- Termius version
- What you expected vs. what happened
- Any error output

## Development

### Requirements

- [Go](https://go.dev/dl/) 1.21 or later
- [Git](https://git-scm.com/)
- `make` (included on macOS/Linux; on Windows use [Git Bash](https://gitforwindows.org/) or [WSL](https://learn.microsoft.com/en-us/windows/wsl/))

Dependencies are few: [goleveldb](https://github.com/syndtr/goleveldb) to read Termius data, and `golang.org/x/crypto` and `golang.org/x/term` for the Termimus export.

### Building from source

```bash
git clone https://github.com/jimmyalcala/termius-backup.git
cd termius-backup
make test             # Run tests
make build            # Build for current platform
make build-all        # Build for all platforms (output in dist/)
make install          # Install to /usr/local/bin
make clean            # Remove build artifacts
```

### Running locally

```bash
go run . help                # Run without building
go run . backup              # Test backup
go run . list my-backup.tbk  # Test list
go run . termimus --new-vault -o /tmp/test.json  # Test Termimus export
```

## License

[MIT](LICENSE)
