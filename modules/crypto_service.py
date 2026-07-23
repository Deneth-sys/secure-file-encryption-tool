"""Streaming password-based file encryption using AES-256-GCM."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from struct import pack, unpack

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from modules.file_utils import (
    create_temporary_output,
    delete_if_exists,
    get_unique_path,
    replace_file_safely,
    validate_input_file,
)


MAGIC = b"SFE1"
VERSION = 1
ENCRYPTED_EXTENSION = ".sfe"

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32

# Process files in 1 MB chunks.
CHUNK_SIZE = 1024 * 1024

MAX_FILENAME_BYTES = 65_535

# Scrypt key-derivation settings.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1

ProgressCallback = Callable[[int, int], None]


class CryptoError(Exception):
    """Base exception for encryption and decryption failures."""


class InvalidEncryptedFileError(CryptoError):
    """Raised when the selected file is not a valid encrypted file."""


class AuthenticationError(CryptoError):
    """Raised for an incorrect password or modified encrypted data."""


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 256-bit AES key from a password.

    Scrypt makes password guessing more expensive by requiring
    both processing power and memory.
    """
    if not password:
        raise ValueError("Password cannot be empty.")

    if len(salt) != SALT_SIZE:
        raise ValueError(
            f"Salt must be exactly {SALT_SIZE} bytes."
        )

    kdf = Scrypt(
        salt=salt,
        length=KEY_SIZE,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    )

    return kdf.derive(password.encode("utf-8"))


def _build_header(
    original_name: str,
    salt: bytes,
    nonce: bytes,
) -> bytes:
    """Create the authenticated encrypted-file header."""
    filename_bytes = original_name.encode("utf-8")

    if not filename_bytes:
        raise ValueError(
            "The original filename cannot be empty."
        )

    if len(filename_bytes) > MAX_FILENAME_BYTES:
        raise ValueError(
            "The filename is too long to store safely."
        )

    return b"".join(
        (
            MAGIC,
            bytes((VERSION,)),
            salt,
            nonce,
            pack(">H", len(filename_bytes)),
            filename_bytes,
        )
    )


def _read_header(
    source,
) -> tuple[bytes, bytes, bytes, str]:
    """Read and validate the encrypted-file header."""
    fixed_size = (
        len(MAGIC)
        + 1
        + SALT_SIZE
        + NONCE_SIZE
        + 2
    )

    fixed = source.read(fixed_size)

    if len(fixed) != fixed_size:
        raise InvalidEncryptedFileError(
            "The encrypted file header is incomplete."
        )

    offset = 0

    magic = fixed[offset:offset + len(MAGIC)]
    offset += len(MAGIC)

    if magic != MAGIC:
        raise InvalidEncryptedFileError(
            "This is not a valid .sfe encrypted file."
        )

    version = fixed[offset]
    offset += 1

    if version != VERSION:
        raise InvalidEncryptedFileError(
            f"Unsupported encrypted-file version: {version}."
        )

    salt = fixed[offset:offset + SALT_SIZE]
    offset += SALT_SIZE

    nonce = fixed[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE

    filename_length = unpack(
        ">H",
        fixed[offset:offset + 2],
    )[0]

    if filename_length == 0:
        raise InvalidEncryptedFileError(
            "The encrypted filename is missing."
        )

    filename_bytes = source.read(filename_length)

    if len(filename_bytes) != filename_length:
        raise InvalidEncryptedFileError(
            "The encrypted filename is incomplete."
        )

    try:
        stored_name = filename_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidEncryptedFileError(
            "The stored filename is invalid."
        ) from exc

    # Prevent unsafe directory paths from being stored.
    safe_name = Path(stored_name).name

    if not safe_name or safe_name != stored_name:
        raise InvalidEncryptedFileError(
            "The stored filename is unsafe."
        )

    header = fixed + filename_bytes

    return header, salt, nonce, safe_name


def is_encrypted_file(path: str | Path) -> bool:
    """
    Check whether a file was encrypted by this application.

    This checks the file signature instead of trusting only
    the filename extension.
    """
    try:
        file_path = validate_input_file(path)

        with file_path.open("rb") as source:
            return source.read(len(MAGIC)) == MAGIC

    except (OSError, ValueError):
        return False


def read_original_filename(path: str | Path) -> str:
    """Return the original filename stored in an encrypted file."""
    source_path = validate_input_file(path)

    with source_path.open("rb") as source:
        _, _, _, original_name = _read_header(source)

    return original_name


def encrypt_file(
    input_path: str | Path,
    password: str,
    output_path: str | Path | None = None,
    progress_callback: ProgressCallback | None = None,
) -> Path:
    """
    Encrypt a file with AES-256-GCM.

    File format:

    MAGIC
    VERSION
    SALT
    NONCE
    FILENAME LENGTH
    ORIGINAL FILENAME
    CIPHERTEXT
    AUTHENTICATION TAG
    """
    source_path = validate_input_file(input_path)

    if not password:
        raise ValueError("Password cannot be empty.")

    if output_path is None:
        destination = get_unique_path(
            source_path.with_name(
                source_path.name + ENCRYPTED_EXTENSION
            )
        )
    else:
        destination = Path(
            output_path
        ).expanduser().resolve()

    if destination == source_path:
        raise ValueError(
            "The encrypted file cannot overwrite "
            "the original file."
        )

    if destination.exists():
        raise FileExistsError(
            f"Output file already exists: {destination}"
        )

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    key = derive_key(password, salt)

    header = _build_header(
        source_path.name,
        salt,
        nonce,
    )

    total_size = source_path.stat().st_size

    cipher = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce),
    )

    encryptor = cipher.encryptor()

    # Authenticate the file metadata.
    encryptor.authenticate_additional_data(header)

    temporary_file, temporary_path = (
        create_temporary_output(destination)
    )

    try:
        processed = 0

        with (
            temporary_file as output,
            source_path.open("rb") as source,
        ):
            output.write(header)

            while chunk := source.read(CHUNK_SIZE):
                encrypted_chunk = encryptor.update(chunk)
                output.write(encrypted_chunk)

                processed += len(chunk)

                if progress_callback:
                    progress_callback(
                        processed,
                        total_size,
                    )

            output.write(encryptor.finalize())

            # GCM authentication tag.
            output.write(encryptor.tag)

            output.flush()
            os.fsync(output.fileno())

        replace_file_safely(
            temporary_path,
            destination,
        )

    except Exception:
        delete_if_exists(temporary_path)
        raise

    if progress_callback:
        progress_callback(total_size, total_size)

    return destination


def decrypt_file(
    input_path: str | Path,
    password: str,
    output_path: str | Path | None = None,
    progress_callback: ProgressCallback | None = None,
) -> Path:
    """Decrypt a file created by encrypt_file()."""
    source_path = validate_input_file(input_path)

    if not password:
        raise ValueError("Password cannot be empty.")

    source_size = source_path.stat().st_size

    with source_path.open("rb") as source:
        header, salt, nonce, original_name = (
            _read_header(source)
        )

        ciphertext_start = source.tell()

        if source_size < ciphertext_start + TAG_SIZE:
            raise InvalidEncryptedFileError(
                "The encrypted file is incomplete "
                "or corrupted."
            )

        # Authentication tag is stored at the end.
        source.seek(-TAG_SIZE, os.SEEK_END)
        tag = source.read(TAG_SIZE)

        ciphertext_size = (
            source_size
            - ciphertext_start
            - TAG_SIZE
        )

    if output_path is None:
        destination = get_unique_path(
            source_path.with_name(original_name)
        )
    else:
        destination = Path(
            output_path
        ).expanduser().resolve()

    if destination == source_path:
        raise ValueError(
            "The decrypted file cannot overwrite "
            "the encrypted file."
        )

    if destination.exists():
        raise FileExistsError(
            f"Output file already exists: {destination}"
        )

    key = derive_key(password, salt)

    cipher = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce, tag),
    )

    decryptor = cipher.decryptor()

    # Verify the same authenticated metadata.
    decryptor.authenticate_additional_data(header)

    temporary_file, temporary_path = (
        create_temporary_output(destination)
    )

    try:
        processed = 0
        remaining = ciphertext_size

        with (
            temporary_file as output,
            source_path.open("rb") as source,
        ):
            source.seek(ciphertext_start)

            while remaining > 0:
                chunk_size = min(
                    CHUNK_SIZE,
                    remaining,
                )

                chunk = source.read(chunk_size)

                if not chunk:
                    raise InvalidEncryptedFileError(
                        "The encrypted file ended "
                        "unexpectedly."
                    )

                decrypted_chunk = decryptor.update(chunk)
                output.write(decrypted_chunk)

                processed += len(chunk)
                remaining -= len(chunk)

                if progress_callback:
                    progress_callback(
                        processed,
                        ciphertext_size,
                    )

            output.write(decryptor.finalize())

            output.flush()
            os.fsync(output.fileno())

        replace_file_safely(
            temporary_path,
            destination,
        )

    except InvalidTag as exc:
        delete_if_exists(temporary_path)

        raise AuthenticationError(
            "Decryption failed. The password is "
            "incorrect or the file was modified."
        ) from exc

    except Exception:
        delete_if_exists(temporary_path)
        raise

    if progress_callback:
        progress_callback(
            ciphertext_size,
            ciphertext_size,
        )

    return destination