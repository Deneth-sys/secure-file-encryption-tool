from pathlib import Path

import pytest

from modules.crypto_service import (
    AuthenticationError,
    InvalidEncryptedFileError,
    decrypt_file,
    derive_key,
    encrypt_file,
    is_encrypted_file,
    read_original_filename,
)


def test_encrypt_decrypt_text_file(
    tmp_path: Path,
) -> None:
    original = tmp_path / "notes.txt"

    original.write_text(
        "Confidential portfolio project",
        encoding="utf-8",
    )

    encrypted = encrypt_file(
        original,
        "strong-password",
    )

    decrypted = decrypt_file(
        encrypted,
        "strong-password",
    )

    assert encrypted.exists()
    assert encrypted.suffix == ".sfe"

    assert decrypted.read_text(
        encoding="utf-8"
    ) == original.read_text(
        encoding="utf-8"
    )


def test_encrypt_decrypt_binary_file(
    tmp_path: Path,
) -> None:
    original = tmp_path / "sample.bin"

    expected_data = bytes(range(256)) * 100

    original.write_bytes(expected_data)

    encrypted = encrypt_file(
        original,
        "binary-password",
    )

    original.unlink()

    decrypted = decrypt_file(
        encrypted,
        "binary-password",
    )

    assert decrypted.name == "sample.bin"
    assert decrypted.read_bytes() == expected_data


def test_wrong_password_fails_without_output(
    tmp_path: Path,
) -> None:
    original = tmp_path / "secret.txt"

    original.write_text(
        "secret",
        encoding="utf-8",
    )

    encrypted = encrypt_file(
        original,
        "correct-password",
    )

    original.unlink()

    with pytest.raises(
        AuthenticationError,
        match="password is incorrect",
    ):
        decrypt_file(
            encrypted,
            "wrong-password",
        )

    assert not original.exists()


def test_corrupted_file_is_rejected(
    tmp_path: Path,
) -> None:
    invalid = tmp_path / "broken.sfe"

    invalid.write_bytes(
        b"not-a-valid-encrypted-file"
    )

    with pytest.raises(
        InvalidEncryptedFileError
    ):
        decrypt_file(
            invalid,
            "password",
        )


def test_original_filename_is_stored(
    tmp_path: Path,
) -> None:
    original = tmp_path / "report final.pdf"

    original.write_bytes(
        b"PDF test content"
    )

    encrypted = encrypt_file(
        original,
        "password-123",
    )

    assert is_encrypted_file(encrypted)

    assert read_original_filename(
        encrypted
    ) == "report final.pdf"


def test_existing_output_gets_unique_name(
    tmp_path: Path,
) -> None:
    original = tmp_path / "photo.jpg"

    original.write_bytes(
        b"image-data"
    )

    first = encrypt_file(
        original,
        "password-123",
    )

    second = encrypt_file(
        original,
        "password-123",
    )

    assert first.name == "photo.jpg.sfe"
    assert second.name == "photo.jpg_1.sfe"


def test_empty_password_is_rejected(
    tmp_path: Path,
) -> None:
    original = tmp_path / "test.txt"

    original.write_text(
        "data",
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="Password cannot be empty",
    ):
        encrypt_file(
            original,
            "",
        )


def test_key_derivation_is_deterministic() -> None:
    salt = b"1234567890abcdef"

    first_key = derive_key(
        "same-password",
        salt,
    )

    second_key = derive_key(
        "same-password",
        salt,
    )

    different_key = derive_key(
        "other-password",
        salt,
    )

    assert first_key == second_key
    assert first_key != different_key