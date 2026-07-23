# Secure File Encryption Tool

A clean desktop application for encrypting and decrypting files with a password.

The application uses streaming AES-256-GCM encryption, Scrypt key derivation, authenticated metadata, safe temporary files, and a responsive CustomTkinter interface.

## Features

- Encrypt any file using AES-256-GCM
- Derive encryption keys using Scrypt
- Process files in chunks
- Detect incorrect passwords
- Detect modified or corrupted files
- Store and restore the original filename
- Prevent accidental overwriting
- Keep the GUI responsive using threading
- Test the backend using pytest

## Project Structure

```text
secure-file-encryption-tool/
├── main.py
├── README.md
├── requirements.txt
├── .gitignore
├── LICENSE
├── modules/
│   ├── __init__.py
│   ├── crypto_service.py
│   └── file_utils.py
├── tests/
│   ├── __init__.py
│   └── test_crypto_service.py
└── assets/
    └── .gitkeep