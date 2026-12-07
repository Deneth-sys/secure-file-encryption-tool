# Secure File Encryption Tool

A desktop application for encrypting and decrypting files using **AES-256-GCM** and **Scrypt**.

Built with Python and CustomTkinter, the project combines strong encryption with a simple graphical interface, making file protection straightforward.

\<p align="left">   \<img src="[https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square\&logo=python\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/CustomTkinter-GUI-2C2C2C?style=flat-square](https://img.shields.io/badge/CustomTkinter-GUI-2C2C2C?style=flat-square)" />   \<img src="[https://img.shields.io/badge/AES-256--GCM-008080?style=flat-square](https://img.shields.io/badge/AES-256--GCM-008080?style=flat-square)" />   \<img src="[https://img.shields.io/badge/Scrypt-Key%20Derivation-6C63FF?style=flat-square](https://img.shields.io/badge/Scrypt-Key%20Derivation-6C63FF?style=flat-square)" />   \<img src="[https://img.shields.io/badge/Pytest-Testing-0A9EDC?style=flat-square&logo=pytest&logoColor=white](https://img.shields.io/badge/Pytest-Testing-0A9EDC?style=flat-square\&logo=pytest\&logoColor=white)" /> \</p>

## Features

- **File Encryption & Decryption** — Securely encrypt and decrypt files.
- **AES-256-GCM** — Authenticated encryption for file protection.
- **Scrypt** — Password-based key derivation.
- **Multiple File Types** — Supports different file formats.
- **Filename Recovery** — Restores original filenames after decryption.
- **Error Detection** — Handles incorrect passwords and corrupted files.
- **Desktop Interface** — A clean and responsive graphical interface.
- **Automated Testing** — Includes tests using Pytest.

## Tech Stack

| Technology    | Purpose                       |
| :------------ | :---------------------------- |
| Python 3.12   | Core application              |
| CustomTkinter | Graphical user interface      |
| Cryptography  | Encryption and key derivation |
| Pytest        | Automated testing             |

## Project Structure

```text
secure-file-encryption-tool/
│
├── main.py
├── README.md
├── requirements.txt
├── LICENSE
├── .gitignore
│
├── modules/       # Application modules
├── tests/         # Automated tests
└── assets/        # Application assets
```

## Getting Started

To run the application locally, follow these steps.

### Prerequisites

- Python 3.12
- pip

### 1. Clone the repository

```bash
git clone https://github.com/Deneth-sys/secure-file-encryption-tool.git
```

### 2. Navigate to the project directory

```bash
cd secure-file-encryption-tool
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the application

```bash
python main.py
```

## Running Tests

The project includes automated tests to check the application's functionality.

Run the test suite using:

```bash
python -m pytest -v
```

**Expected result:**

```text
8 passed
```

## About the Project

This project was built to explore practical file encryption and password-based key derivation using Python.

It provided an opportunity to work with cryptographic libraries, desktop application development, error handling, and automated testing while bringing everything together into one application.

## Author

**Denethra Perera**

Aspiring Cybersecurity Professional

- GitHub: [@Deneth-sys](https://github.com/Deneth-sys)

## License

This project is licensed under the [MIT License](LICENSE).
