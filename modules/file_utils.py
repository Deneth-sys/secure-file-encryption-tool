"""File-system helpers used by the encryption application."""

from __future__ import annotations

import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import BinaryIO


def get_unique_path(path: Path) -> Path:
    """Return path or a numbered alternative when it already exists."""
    path = path.expanduser().resolve()

    if not path.exists():
        return path

    counter = 1

    while True:
        candidate = path.with_name(
            f"{path.stem}_{counter}{path.suffix}"
        )

        if not candidate.exists():
            return candidate

        counter += 1


def validate_input_file(path: str | Path) -> Path:
    """Validate an input path and return an absolute Path."""
    resolved = Path(path).expanduser().resolve()

    if not resolved.exists():
        raise FileNotFoundError(f"File not found: {resolved}")

    if not resolved.is_file():
        raise ValueError("The selected path is not a file.")

    return resolved


def create_temporary_output(
    destination: Path,
) -> tuple[BinaryIO, Path]:
    """
    Create a temporary file beside the destination.

    The temporary file is replaced atomically after the operation
    finishes successfully.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)

    temporary = NamedTemporaryFile(
        mode="w+b",
        prefix=f".{destination.name}.",
        suffix=".tmp",
        dir=destination.parent,
        delete=False,
    )

    return temporary, Path(temporary.name)


def replace_file_safely(
    temporary_path: Path,
    destination: Path,
) -> None:
    """Atomically move a completed temporary file."""
    os.replace(temporary_path, destination)


def delete_if_exists(path: Path) -> None:
    """Delete a path if it exists, ignoring cleanup errors."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass