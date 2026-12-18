# BackupRush

Encrypted, incremental backup from your PC to external drives.

- First backup copies everything; later backups copy only new/modified files
- AES-256-GCM encryption (key from your password via scrypt), tamper detection
- Circular progress UI

**Keep your password safe: without it a backup cannot be restored.**

## Install
Download `BackupRush-Setup.exe` from the [Releases](../../releases) page and run it.

## Run from source
```
pip install -r requirements.txt
python backuprush.py
```

## Build the installer
Push a version tag and GitHub Actions builds and publishes the setup file:
```
git tag v1.0.0
git push origin v1.0.0
```
