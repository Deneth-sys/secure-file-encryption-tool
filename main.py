"""CustomTkinter interface for the Secure File Encryption Tool."""

from __future__ import annotations

import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from modules.crypto_service import (
    AuthenticationError,
    CryptoError,
    decrypt_file,
    encrypt_file,
    is_encrypted_file,
)


APP_TITLE = "Secure File Encryption Tool"
MIN_PASSWORD_LENGTH = 8

ctk.set_appearance_mode("System")
ctk.set_default_color_theme("blue")


class EncryptionApp(ctk.CTk):
    """Main application window."""

    def __init__(self) -> None:
        super().__init__()

        self.title(APP_TITLE)
        self.geometry("760x530")
        self.minsize(680, 500)

        self.file_path = tk.StringVar()
        self.password = tk.StringVar()
        self.confirm_password = tk.StringVar()

        self.show_password = tk.BooleanVar(
            value=False
        )

        self.operation_running = False

        self._create_widgets()

    def _create_widgets(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        container = ctk.CTkFrame(
            self,
            corner_radius=18,
        )

        container.grid(
            row=0,
            column=0,
            padx=24,
            pady=24,
            sticky="nsew",
        )

        container.grid_columnconfigure(
            0,
            weight=1,
        )

        title = ctk.CTkLabel(
            container,
            text="Secure File Encryption",
            font=ctk.CTkFont(
                size=28,
                weight="bold",
            ),
        )

        title.grid(
            row=0,
            column=0,
            padx=28,
            pady=(28, 4),
        )

        subtitle = ctk.CTkLabel(
            container,
            text=(
                "Protect files with password-based "
                "AES-256-GCM encryption."
            ),
            text_color=("gray35", "gray70"),
            font=ctk.CTkFont(size=14),
        )

        subtitle.grid(
            row=1,
            column=0,
            padx=28,
            pady=(0, 22),
        )

        file_frame = ctk.CTkFrame(
            container,
            fg_color="transparent",
        )

        file_frame.grid(
            row=2,
            column=0,
            padx=28,
            pady=8,
            sticky="ew",
        )

        file_frame.grid_columnconfigure(
            0,
            weight=1,
        )

        self.file_entry = ctk.CTkEntry(
            file_frame,
            textvariable=self.file_path,
            placeholder_text=(
                "Choose a file to encrypt or decrypt"
            ),
            height=42,
        )

        self.file_entry.grid(
            row=0,
            column=0,
            padx=(0, 10),
            sticky="ew",
        )

        self.browse_button = ctk.CTkButton(
            file_frame,
            text="Browse",
            width=110,
            height=42,
            command=self._browse_file,
        )

        self.browse_button.grid(
            row=0,
            column=1,
        )

        password_frame = ctk.CTkFrame(
            container,
            fg_color="transparent",
        )

        password_frame.grid(
            row=3,
            column=0,
            padx=28,
            pady=8,
            sticky="ew",
        )

        password_frame.grid_columnconfigure(
            (0, 1),
            weight=1,
        )

        self.password_entry = ctk.CTkEntry(
            password_frame,
            textvariable=self.password,
            placeholder_text="Password",
            show="•",
            height=42,
        )

        self.password_entry.grid(
            row=0,
            column=0,
            padx=(0, 6),
            sticky="ew",
        )

        self.confirm_entry = ctk.CTkEntry(
            password_frame,
            textvariable=self.confirm_password,
            placeholder_text=(
                "Confirm password "
                "(encryption only)"
            ),
            show="•",
            height=42,
        )

        self.confirm_entry.grid(
            row=0,
            column=1,
            padx=(6, 0),
            sticky="ew",
        )

        self.show_checkbox = ctk.CTkCheckBox(
            container,
            text="Show passwords",
            variable=self.show_password,
            command=self._toggle_password_visibility,
        )

        self.show_checkbox.grid(
            row=4,
            column=0,
            padx=28,
            pady=(4, 14),
            sticky="w",
        )

        button_frame = ctk.CTkFrame(
            container,
            fg_color="transparent",
        )

        button_frame.grid(
            row=5,
            column=0,
            padx=28,
            pady=8,
        )

        self.encrypt_button = ctk.CTkButton(
            button_frame,
            text="Encrypt File",
            width=170,
            height=44,
            command=self._start_encrypt,
        )

        self.encrypt_button.grid(
            row=0,
            column=0,
            padx=8,
        )

        self.decrypt_button = ctk.CTkButton(
            button_frame,
            text="Decrypt File",
            width=170,
            height=44,
            fg_color="#B93A32",
            hover_color="#922E28",
            command=self._start_decrypt,
        )

        self.decrypt_button.grid(
            row=0,
            column=1,
            padx=8,
        )

        self.progress_bar = ctk.CTkProgressBar(
            container,
            height=12,
        )

        self.progress_bar.grid(
            row=6,
            column=0,
            padx=28,
            pady=(18, 8),
            sticky="ew",
        )

        self.progress_bar.set(0)

        self.status_label = ctk.CTkLabel(
            container,
            text="Select a file to begin.",
            wraplength=620,
            font=ctk.CTkFont(size=13),
        )

        self.status_label.grid(
            row=7,
            column=0,
            padx=28,
            pady=(4, 8),
        )

        security_note = ctk.CTkLabel(
            container,
            text=(
                "Your password is never stored. "
                "Keep it safe—encrypted files "
                "cannot be recovered without it."
            ),
            wraplength=620,
            text_color=("gray40", "gray65"),
            font=ctk.CTkFont(size=12),
        )

        security_note.grid(
            row=8,
            column=0,
            padx=28,
            pady=(4, 24),
        )

    def _browse_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select a file",
            filetypes=(
                ("All files", "*.*"),
            ),
        )

        if not selected:
            return

        self.file_path.set(selected)

        file_name = Path(selected).name

        action = (
            "decrypt"
            if is_encrypted_file(selected)
            else "encrypt"
        )

        self.status_label.configure(
            text=(
                f"Selected: {file_name} "
                f"— ready to {action}."
            )
        )

    def _toggle_password_visibility(self) -> None:
        character = (
            ""
            if self.show_password.get()
            else "•"
        )

        self.password_entry.configure(
            show=character
        )

        self.confirm_entry.configure(
            show=character
        )

    def _validate_common_inputs(
        self,
    ) -> tuple[Path, str] | None:
        selected_path = self.file_path.get().strip()
        password = self.password.get()

        if not selected_path:
            messagebox.showerror(
                APP_TITLE,
                "Please select a file.",
            )
            return None

        if not Path(selected_path).is_file():
            messagebox.showerror(
                APP_TITLE,
                "The selected file does not exist.",
            )
            return None

        if not password:
            messagebox.showerror(
                APP_TITLE,
                "Please enter a password.",
            )
            return None

        return Path(selected_path), password

    def _start_encrypt(self) -> None:
        values = self._validate_common_inputs()

        if values is None:
            return

        source, password = values

        if len(password) < MIN_PASSWORD_LENGTH:
            messagebox.showerror(
                APP_TITLE,
                (
                    "Use a password with at least "
                    f"{MIN_PASSWORD_LENGTH} characters."
                ),
            )
            return

        if password != self.confirm_password.get():
            messagebox.showerror(
                APP_TITLE,
                "The passwords do not match.",
            )
            return

        if is_encrypted_file(source):
            messagebox.showerror(
                APP_TITLE,
                (
                    "This file is already encrypted "
                    "by this application."
                ),
            )
            return

        self._run_operation(
            "encrypt",
            source,
            password,
        )

    def _start_decrypt(self) -> None:
        values = self._validate_common_inputs()

        if values is None:
            return

        source, password = values

        if not is_encrypted_file(source):
            messagebox.showerror(
                APP_TITLE,
                (
                    "Select a valid .sfe file created "
                    "by this application."
                ),
            )
            return

        self._run_operation(
            "decrypt",
            source,
            password,
        )

    def _run_operation(
        self,
        operation: str,
        source: Path,
        password: str,
    ) -> None:
        if self.operation_running:
            return

        self._set_busy(True)
        self.progress_bar.set(0)

        self.status_label.configure(
            text=(
                f"{operation.title()}ing "
                f"{source.name}..."
            )
        )

        thread = threading.Thread(
            target=self._worker,
            args=(
                operation,
                source,
                password,
            ),
            daemon=True,
        )

        thread.start()

    def _worker(
        self,
        operation: str,
        source: Path,
        password: str,
    ) -> None:
        last_percent = -1

        def report_progress(
            processed: int,
            total: int,
        ) -> None:
            nonlocal last_percent

            if total == 0:
                percent = 100
            else:
                percent = int(
                    (processed / total) * 100
                )

            percent = max(
                0,
                min(percent, 100),
            )

            if percent != last_percent:
                last_percent = percent

                self.after(
                    0,
                    self._update_progress,
                    percent,
                )

        try:
            if operation == "encrypt":
                output = encrypt_file(
                    source,
                    password,
                    progress_callback=report_progress,
                )
            else:
                output = decrypt_file(
                    source,
                    password,
                    progress_callback=report_progress,
                )

            self.after(
                0,
                self._operation_succeeded,
                operation,
                output,
            )

        except (
            AuthenticationError,
            CryptoError,
            OSError,
            ValueError,
        ) as exc:
            self.after(
                0,
                self._operation_failed,
                str(exc),
            )

        except Exception as exc:
            self.after(
                0,
                self._operation_failed,
                f"Unexpected error: {exc}",
            )

    def _update_progress(
        self,
        percent: int,
    ) -> None:
        self.progress_bar.set(
            percent / 100
        )

        self.status_label.configure(
            text=f"Processing... {percent}%"
        )

    def _operation_succeeded(
        self,
        operation: str,
        output: Path,
    ) -> None:
        self._set_busy(False)
        self.progress_bar.set(1)

        self.password.set("")
        self.confirm_password.set("")

        self.status_label.configure(
            text=(
                f"{operation.title()}ion completed: "
                f"{output.name}"
            )
        )

        messagebox.showinfo(
            APP_TITLE,
            (
                f"File {operation}ed successfully."
                f"\n\nSaved to:\n{output}"
            ),
        )

    def _operation_failed(
        self,
        message: str,
    ) -> None:
        self._set_busy(False)
        self.progress_bar.set(0)

        self.status_label.configure(
            text="Operation failed."
        )

        messagebox.showerror(
            APP_TITLE,
            message,
        )

    def _set_busy(
        self,
        busy: bool,
    ) -> None:
        self.operation_running = busy

        state = (
            "disabled"
            if busy
            else "normal"
        )

        self.browse_button.configure(state=state)
        self.encrypt_button.configure(state=state)
        self.decrypt_button.configure(state=state)
        self.file_entry.configure(state=state)
        self.password_entry.configure(state=state)
        self.confirm_entry.configure(state=state)
        self.show_checkbox.configure(state=state)


if __name__ == "__main__":
    app = EncryptionApp()
    app.mainloop()