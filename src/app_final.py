import tkinter as tk
from tkinter import messagebox
from datetime import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crypto_engine import SecureLinkCrypto


class SecureLinkApp:
    def __init__(self, root):
        self.root = root
        self.root.title("SecureLink | AES-256-GCM Security Simulator")
        self.root.geometry("1280x680")
        self.root.minsize(1050, 620)

        try:
            self.root.state("zoomed")
        except tk.TclError:
            pass

        self.crypto = SecureLinkCrypto()

        self.key = None
        self.nonce = None
        self.original_ciphertext_and_tag = None
        self.network_ciphertext_and_tag = None

        self.wrong_key_mode = False
        self.attack_mode = False

        self.setup_theme()
        self.build_interface()

        self.log_event(
            "SYSTEM",
            "SecureLink initialized. Ready for secure communication."
        )

    # =========================================================
    # THEME
    # =========================================================

    def setup_theme(self):
        self.bg = "#080d1a"
        self.panel = "#101827"
        self.panel_alt = "#151f32"
        self.input_bg = "#0b1220"

        self.white = "#f8fafc"
        self.muted = "#94a3b8"
        self.border = "#2b3950"

        self.blue = "#3b82f6"
        self.green = "#22c55e"
        self.red = "#ef4444"
        self.orange = "#f59e0b"

        self.root.configure(bg=self.bg)

    # =========================================================
    # REUSABLE COMPONENTS
    # =========================================================

    def button(self, parent, text, command, color):
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=color,
            fg="white",
            activebackground=color,
            activeforeground="white",
            relief="flat",
            bd=0,
            cursor="hand2",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=7
        )

    def text_box(self, parent, height=3):
        return tk.Text(
            parent,
            height=height,
            bg=self.input_bg,
            fg=self.white,
            insertbackground="white",
            selectbackground=self.blue,
            relief="flat",
            bd=0,
            wrap="word",
            font=("Consolas", 9),
            padx=8,
            pady=6
        )

    def title_label(self, parent, text):
        return tk.Label(
            parent,
            text=text,
            bg=self.panel,
            fg=self.white,
            font=("Segoe UI", 9, "bold")
        )

    def replace_text(self, widget, value):
        widget.delete("1.0", "end")
        widget.insert("1.0", value)

    # =========================================================
    # MAIN INTERFACE
    # =========================================================

    def build_interface(self):

        # ---------------- HEADER ----------------

        header = tk.Frame(
            self.root,
            bg=self.bg
        )

        header.pack(
            fill="x",
            padx=20,
            pady=(5, 2)
        )

        tk.Label(
            header,
            text="SECURELINK",
            bg=self.bg,
            fg=self.white,
            font=("Segoe UI", 19, "bold")
        ).pack()

        tk.Label(
            header,
            text="Authenticated Secure Communication Simulator",
            bg=self.bg,
            fg=self.muted,
            font=("Segoe UI", 9)
        ).pack()

        tk.Label(
            header,
            text=(
                "AES-256-GCM  •  CONFIDENTIALITY  •  "
                "INTEGRITY  •  AUTHENTICATION"
            ),
            bg=self.bg,
            fg=self.blue,
            font=("Segoe UI", 8, "bold")
        ).pack(pady=(2, 0))

        # ---------------- FLOW BAR ----------------

        flow = tk.Frame(
            self.root,
            bg=self.panel_alt
        )

        flow.pack(
            fill="x",
            padx=30,
            pady=(4, 5)
        )

        tk.Label(
            flow,
            text=(
                "ALICE   →   AES-256-GCM ENCRYPTION   →   "
                "INSECURE NETWORK   →   AUTHENTICATION   →   BOB"
            ),
            bg=self.panel_alt,
            fg=self.white,
            font=("Segoe UI", 8, "bold"),
            pady=5
        ).pack()

        # ---------------- MAIN PANELS ----------------

        main = tk.Frame(
            self.root,
            bg=self.bg
        )

        main.pack(
            fill="both",
            expand=True,
            padx=22
        )

        for column in range(3):
            main.grid_columnconfigure(
                column,
                weight=1,
                uniform="panel"
            )

        main.grid_rowconfigure(
            0,
            weight=1
        )

        self.alice = self.create_panel(
            main,
            "ALICE — SENDER",
            "Plaintext → AES-256-GCM encryption",
            0
        )

        self.network = self.create_panel(
            main,
            "NETWORK — TRANSMISSION",
            "Encrypted data travels through the channel",
            1
        )

        self.bob = self.create_panel(
            main,
            "BOB — RECEIVER",
            "Authenticate first, then decrypt",
            2
        )

        self.build_alice()
        self.build_network()
        self.build_bob()

        # ---------------- EVENT LOG ----------------

        log_frame = tk.Frame(
            self.root,
            bg=self.panel,
            highlightbackground=self.border,
            highlightthickness=1
        )

        log_frame.pack(
            fill="x",
            padx=30,
            pady=(4, 3)
        )

        log_header = tk.Frame(
            log_frame,
            bg=self.panel
        )

        log_header.pack(
            fill="x"
        )

        tk.Label(
            log_header,
            text="SECURITY EVENT LOG",
            bg=self.panel,
            fg=self.white,
            font=("Segoe UI", 8, "bold")
        ).pack(
            side="left",
            padx=10,
            pady=(4, 1)
        )

        tk.Label(
            log_header,
            text="Live audit trail",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 7)
        ).pack(
            side="right",
            padx=10
        )

        self.event_log = tk.Text(
            log_frame,
            height=2,
            bg=self.input_bg,
            fg=self.muted,
            relief="flat",
            bd=0,
            state="disabled",
            font=("Consolas", 8),
            padx=7,
            pady=3
        )

        self.event_log.pack(
            fill="x",
            padx=8,
            pady=(1, 5)
        )

        # ---------------- STATUS BAR ----------------

        self.status = tk.Label(
            self.root,
            text="STATUS: Ready for secure communication",
            bg=self.panel_alt,
            fg=self.green,
            font=("Segoe UI", 8, "bold"),
            anchor="w",
            padx=20,
            pady=5
        )

        self.status.pack(
            fill="x"
        )

    # =========================================================
    # PANEL CREATION
    # =========================================================

    def create_panel(
        self,
        parent,
        title,
        subtitle,
        column
    ):

        frame = tk.Frame(
            parent,
            bg=self.panel,
            highlightbackground=self.border,
            highlightthickness=1
        )

        frame.grid(
            row=0,
            column=column,
            sticky="nsew",
            padx=5
        )

        tk.Label(
            frame,
            text=title,
            bg=self.panel,
            fg=self.white,
            font=("Segoe UI", 12, "bold")
        ).pack(
            pady=(8, 1)
        )

        tk.Label(
            frame,
            text=subtitle,
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 7)
        ).pack(
            pady=(0, 7)
        )

        return frame

    # =========================================================
    # ALICE PANEL
    # =========================================================

    def build_alice(self):

        self.title_label(
            self.alice,
            "1. Plaintext Message"
        ).pack(
            anchor="w",
            padx=14
        )

        self.message_box = self.text_box(
            self.alice,
            height=3
        )

        self.message_box.pack(
            fill="x",
            padx=14,
            pady=(4, 6)
        )

        self.message_box.insert(
            "1.0",
            "Hello Bob! This is a confidential message."
        )

        self.button(
            self.alice,
            "ENCRYPT & SEND",
            self.encrypt_and_send,
            self.blue
        ).pack(
            fill="x",
            padx=14,
            pady=(1, 8)
        )

        self.title_label(
            self.alice,
            "2. AES-256 Secret Key"
        ).pack(
            anchor="w",
            padx=14
        )

        tk.Label(
            self.alice,
            text="256-bit key • Base64 representation",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 7)
        ).pack(
            anchor="w",
            padx=14
        )

        self.key_box = self.text_box(
            self.alice,
            height=2
        )

        self.key_box.pack(
            fill="x",
            padx=14,
            pady=(3, 7)
        )

        info = tk.Label(
            self.alice,
            text=(
                "ALGORITHM:  AES-256-GCM\n"
                "KEY SIZE:   256 bits / 32 bytes\n"
                "SECURITY:   Confidentiality + Integrity + Authentication"
            ),
            justify="left",
            bg=self.panel_alt,
            fg=self.muted,
            font=("Segoe UI", 8),
            padx=10,
            pady=7,
            anchor="w"
        )

        info.pack(
            fill="x",
            padx=14,
            pady=(2, 7)
        )

    # =========================================================
    # NETWORK PANEL
    # =========================================================

    def build_network(self):

        self.title_label(
            self.network,
            "3. Ciphertext"
        ).pack(
            anchor="w",
            padx=14
        )

        self.cipher_box = self.text_box(
            self.network,
            height=3
        )

        self.cipher_box.pack(
            fill="x",
            padx=14,
            pady=(4, 5)
        )

        # Nonce and authentication tag side-by-side

        info_row = tk.Frame(
            self.network,
            bg=self.panel
        )

        info_row.pack(
            fill="x",
            padx=14
        )

        nonce_frame = tk.Frame(
            info_row,
            bg=self.panel
        )

        nonce_frame.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 3)
        )

        tag_frame = tk.Frame(
            info_row,
            bg=self.panel
        )

        tag_frame.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(3, 0)
        )

        tk.Label(
            nonce_frame,
            text="Nonce (96-bit)",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 7, "bold")
        ).pack(
            anchor="w"
        )

        self.nonce_box = self.text_box(
            nonce_frame,
            height=2
        )

        self.nonce_box.pack(
            fill="x",
            pady=(2, 5)
        )

        tk.Label(
            tag_frame,
            text="Authentication Tag (128-bit)",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 7, "bold")
        ).pack(
            anchor="w"
        )

        self.tag_box = self.text_box(
            tag_frame,
            height=2
        )

        self.tag_box.pack(
            fill="x",
            pady=(2, 5)
        )

        self.network_state = tk.Label(
            self.network,
            text="● WAITING FOR TRANSMISSION",
            bg=self.panel_alt,
            fg=self.muted,
            font=("Segoe UI", 8, "bold"),
            pady=6
        )

        self.network_state.pack(
            fill="x",
            padx=14,
            pady=(1, 5)
        )

        self.button(
            self.network,
            "SIMULATE CIPHERTEXT ATTACK",
            self.simulate_attack,
            self.red
        ).pack(
            fill="x",
            padx=14,
            pady=2
        )

        self.button(
            self.network,
            "USE WRONG KEY",
            self.enable_wrong_key,
            self.orange
        ).pack(
            fill="x",
            padx=14,
            pady=2
        )

        self.button(
            self.network,
            "RESET DEMO",
            self.reset_demo,
            "#475569"
        ).pack(
            fill="x",
            padx=14,
            pady=(2, 6)
        )

    # =========================================================
    # BOB PANEL
    # =========================================================

    def build_bob(self):

        self.title_label(
            self.bob,
            "4. Received / Decrypted Message"
        ).pack(
            anchor="w",
            padx=14
        )

        self.received_box = self.text_box(
            self.bob,
            height=3
        )

        self.received_box.pack(
            fill="x",
            padx=14,
            pady=(4, 6)
        )

        self.button(
            self.bob,
            "VERIFY AUTHENTICATION & DECRYPT",
            self.verify_and_decrypt,
            self.green
        ).pack(
            fill="x",
            padx=14,
            pady=(1, 8)
        )

        self.security_state = tk.Label(
            self.bob,
            text="WAITING FOR MESSAGE",
            bg=self.panel_alt,
            fg=self.muted,
            font=("Segoe UI", 10, "bold"),
            pady=8
        )

        self.security_state.pack(
            fill="x",
            padx=14,
            pady=(0, 5)
        )

        self.auth_value = self.result_row(
            self.bob,
            "Authentication",
            "WAITING"
        )

        self.integrity_value = self.result_row(
            self.bob,
            "Integrity",
            "WAITING"
        )

        self.confidentiality_value = self.result_row(
            self.bob,
            "Confidentiality",
            "AES-256-GCM"
        )

        self.action_value = self.result_row(
            self.bob,
            "Receiver Action",
            "WAITING"
        )

        explanation = tk.Label(
            self.bob,
            text=(
                "Bob accepts plaintext only after the GCM\n"
                "authentication tag has been successfully verified."
            ),
            justify="left",
            bg=self.panel_alt,
            fg=self.muted,
            font=("Segoe UI", 8),
            padx=10,
            pady=7,
            anchor="w"
        )

        explanation.pack(
            fill="x",
            padx=14,
            pady=(6, 5)
        )

    def result_row(
        self,
        parent,
        title,
        value
    ):

        row = tk.Frame(
            parent,
            bg=self.panel
        )

        row.pack(
            fill="x",
            padx=14,
            pady=2
        )

        tk.Label(
            row,
            text=title,
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 8)
        ).pack(
            side="left"
        )

        value_label = tk.Label(
            row,
            text=value,
            bg=self.panel,
            fg=self.white,
            font=("Segoe UI", 8, "bold")
        )

        value_label.pack(
            side="right"
        )

        return value_label

    # =========================================================
    # ENCRYPTION
    # =========================================================

    def encrypt_and_send(self):

        message = self.message_box.get(
            "1.0",
            "end-1c"
        )

        if not message:
            messagebox.showwarning(
                "SecureLink",
                "Alice must enter a message first."
            )
            return

        # Fresh 256-bit key
        self.key = self.crypto.generate_key()

        # AES-GCM encryption
        (
            self.nonce,
            self.original_ciphertext_and_tag
        ) = self.crypto.encrypt(
            message,
            self.key
        )

        self.network_ciphertext_and_tag = (
            self.original_ciphertext_and_tag
        )

        self.wrong_key_mode = False
        self.attack_mode = False

        # cryptography AESGCM returns:
        # ciphertext || 16-byte authentication tag

        ciphertext = (
            self.network_ciphertext_and_tag[:-16]
        )

        authentication_tag = (
            self.network_ciphertext_and_tag[-16:]
        )

        self.replace_text(
            self.key_box,
            self.crypto.to_base64(
                self.key
            )
        )

        self.replace_text(
            self.cipher_box,
            self.crypto.to_base64(
                ciphertext
            )
        )

        self.replace_text(
            self.nonce_box,
            self.crypto.to_base64(
                self.nonce
            )
        )

        self.replace_text(
            self.tag_box,
            self.crypto.to_base64(
                authentication_tag
            )
        )

        self.replace_text(
            self.received_box,
            ""
        )

        self.network_state.config(
            text="● ENCRYPTED PAYLOAD IN TRANSIT",
            fg=self.blue
        )

        self.security_state.config(
            text="ENCRYPTED MESSAGE RECEIVED",
            fg=self.blue
        )

        self.set_results(
            "PENDING",
            "PENDING",
            "PROTECTED",
            "VERIFY REQUIRED",
            self.blue
        )

        self.set_status(
            "Alice encrypted the plaintext using AES-256-GCM.",
            self.blue
        )

        self.log_event(
            "ALICE",
            "Generated fresh AES-256 key and 96-bit nonce."
        )

        self.log_event(
            "CRYPTO",
            "Plaintext encrypted using AES-256-GCM."
        )

        self.log_event(
            "NETWORK",
            "Ciphertext and authentication tag transmitted."
        )

    # =========================================================
    # ATTACK SIMULATION
    # =========================================================

    def simulate_attack(self):

        if self.network_ciphertext_and_tag is None:
            messagebox.showwarning(
                "SecureLink",
                "Encrypt and send a message first."
            )
            return

        self.network_ciphertext_and_tag = (
            self.crypto.tamper(
                self.network_ciphertext_and_tag
            )
        )

        self.attack_mode = True

        ciphertext = (
            self.network_ciphertext_and_tag[:-16]
        )

        authentication_tag = (
            self.network_ciphertext_and_tag[-16:]
        )

        self.replace_text(
            self.cipher_box,
            self.crypto.to_base64(
                ciphertext
            )
        )

        self.replace_text(
            self.tag_box,
            self.crypto.to_base64(
                authentication_tag
            )
        )

        self.network_state.config(
            text="● ATTACK: CIPHERTEXT MODIFIED",
            fg=self.red
        )

        self.security_state.config(
            text="UNVERIFIED MODIFIED PAYLOAD",
            fg=self.red
        )

        self.set_results(
            "PENDING",
            "SUSPECTED",
            "NOT VERIFIED",
            "VERIFY REQUIRED",
            self.red
        )

        self.set_status(
            "Attacker modified one bit of ciphertext in transit.",
            self.red
        )

        self.log_event(
            "ATTACK",
            "One bit of the ciphertext was modified."
        )

    # =========================================================
    # WRONG KEY TEST
    # =========================================================

    def enable_wrong_key(self):

        if self.network_ciphertext_and_tag is None:
            messagebox.showwarning(
                "SecureLink",
                "Encrypt and send a message first."
            )
            return

        self.wrong_key_mode = True

        self.network_state.config(
            text="● WRONG KEY TEST ACTIVE",
            fg=self.orange
        )

        self.security_state.config(
            text="INCORRECT KEY SELECTED",
            fg=self.orange
        )

        self.set_status(
            "Bob will attempt authentication using an incorrect key.",
            self.orange
        )

        self.log_event(
            "TEST",
            "Wrong AES key selected for Bob."
        )

    # =========================================================
    # AUTHENTICATION + DECRYPTION
    # =========================================================

    def verify_and_decrypt(self):

        if self.network_ciphertext_and_tag is None:
            messagebox.showwarning(
                "SecureLink",
                "No encrypted message has been received."
            )
            return

        if self.wrong_key_mode:
            key_to_use = self.crypto.generate_key()
        else:
            key_to_use = self.key

        try:

            plaintext = self.crypto.decrypt(
                self.nonce,
                self.network_ciphertext_and_tag,
                key_to_use
            )

            self.replace_text(
                self.received_box,
                plaintext
            )

            self.security_state.config(
                text="SECURE MESSAGE VERIFIED",
                fg=self.green
            )

            self.network_state.config(
                text="● TRANSMISSION AUTHENTICATED",
                fg=self.green
            )

            self.set_results(
                "SUCCESS",
                "VERIFIED",
                "PROTECTED",
                "ACCEPT MESSAGE",
                self.green
            )

            self.set_status(
                "Authentication successful. Bob accepted the message.",
                self.green
            )

            self.log_event(
                "BOB",
                "Authentication tag verified successfully."
            )

            self.log_event(
                "BOB",
                "Ciphertext decrypted and plaintext recovered."
            )

        except ValueError:

            self.replace_text(
                self.received_box,
                (
                    "MESSAGE REJECTED\n"
                    "Authenticated decryption failed.\n"
                    "Wrong key or modified ciphertext detected."
                )
            )

            self.security_state.config(
                text="SECURITY ALERT — MESSAGE REJECTED",
                fg=self.red
            )

            self.network_state.config(
                text="● AUTHENTICATION FAILURE",
                fg=self.red
            )

            self.set_results(
                "FAILED",
                "NOT VERIFIED",
                "NOT TRUSTED",
                "REJECT MESSAGE",
                self.red
            )

            self.set_status(
                "Authentication failed. Bob rejected the message.",
                self.red
            )

            if self.wrong_key_mode and not self.attack_mode:
                reason = "incorrect encryption key"
            elif self.attack_mode:
                reason = "modified ciphertext"
            else:
                reason = "authentication failure"

            self.log_event(
                "SECURITY",
                f"Message rejected: {reason}."
            )

    # =========================================================
    # RESULT DISPLAY
    # =========================================================

    def set_results(
        self,
        authentication,
        integrity,
        confidentiality,
        action,
        color
    ):

        self.auth_value.config(
            text=authentication,
            fg=color
        )

        self.integrity_value.config(
            text=integrity,
            fg=color
        )

        self.confidentiality_value.config(
            text=confidentiality,
            fg=color
        )

        self.action_value.config(
            text=action,
            fg=color
        )

    # =========================================================
    # EVENT LOG
    # =========================================================

    def log_event(
        self,
        category,
        message
    ):

        if not hasattr(
            self,
            "event_log"
        ):
            return

        timestamp = datetime.now().strftime(
            "%H:%M:%S"
        )

        entry = (
            f"[{timestamp}] "
            f"[{category}] "
            f"{message}\n"
        )

        self.event_log.config(
            state="normal"
        )

        self.event_log.insert(
            "end",
            entry
        )

        self.event_log.see(
            "end"
        )

        self.event_log.config(
            state="disabled"
        )

    # =========================================================
    # STATUS
    # =========================================================

    def set_status(
        self,
        message,
        color
    ):

        self.status.config(
            text=f"STATUS: {message}",
            fg=color
        )

    # =========================================================
    # RESET
    # =========================================================

    def reset_demo(self):

        self.key = None
        self.nonce = None
        self.original_ciphertext_and_tag = None
        self.network_ciphertext_and_tag = None

        self.wrong_key_mode = False
        self.attack_mode = False

        self.replace_text(
            self.message_box,
            "Hello Bob! This is a confidential message."
        )

        self.replace_text(
            self.key_box,
            ""
        )

        self.replace_text(
            self.cipher_box,
            ""
        )

        self.replace_text(
            self.nonce_box,
            ""
        )

        self.replace_text(
            self.tag_box,
            ""
        )

        self.replace_text(
            self.received_box,
            ""
        )

        self.network_state.config(
            text="● WAITING FOR TRANSMISSION",
            fg=self.muted
        )

        self.security_state.config(
            text="WAITING FOR MESSAGE",
            fg=self.muted
        )

        self.set_results(
            "WAITING",
            "WAITING",
            "AES-256-GCM",
            "WAITING",
            self.muted
        )

        self.set_status(
            "Demo reset. Ready for secure communication.",
            self.green
        )

        self.log_event(
            "SYSTEM",
            "Demonstration reset."
        )


if __name__ == "__main__":

    root = tk.Tk()

    app = SecureLinkApp(
        root
    )

    root.mainloop()