# LawSecure App
import os
import subprocess
import sys
import tempfile
import threading
from datetime import datetime
from tkinter import filedialog
import customtkinter as ctk
import crypto_utils as C
import database

BG = ("#ffffff", "#222220")
SIDE = ("#f6f6f3", "#1a1a18")
FIELD = ("#f6f6f3", "#2a2a28")
BORDER = ("#dedcd5", "#3a3a37")
TEXT = ("#1f1f1d", "#ecece8")
MUTED = ("#6b6a65", "#a3a29c")
PRIMARY = ("#191919", "#efefef")
PRIMARY_HOVER = ("#3c3c3c", "#d7d7d7")
PRIMARY_TEXT = ("#ffffff", "#191919")
ACCENT_BG = ("#E6F1FB", "#0C447C")
ACCENT_TEXT = ("#185FA5", "#B5D4F4")
HOVER = ("#ebeae4", "#2f2f2c")
LOG_BG = ("#f1efe8", "#161614")
RED_TXT = ("#A32D2D", "#F09595")
GREEN_TXT = ("#3B6D11", "#97C459")
AMBER_TXT = ("#854F0B", "#EF9F27")

GREEN_TAG = (("#EAF3DE", "#27500A"), ("#27500A", "#C0DD97"))
RED_TAG = (("#FCEBEB", "#791F1F"), ("#791F1F", "#F7C1C1"))
AMBER_TAG = (("#FAEEDA", "#633806"), ("#854F0B", "#FAC775"))
GRAY_TAG = (("#F1EFE8", "#444441"), ("#5F5E5A", "#D3D1C7"))

STATUS = {
    "new": ("New", AMBER_TAG),
    "opened": ("Opened", GRAY_TAG),
    "delivered": ("Delivered", GREEN_TAG),
    "verified": ("Verified", GREEN_TAG),
    "integrity_failed": ("Integrity check failed", RED_TAG),
    "signature_invalid": ("Signature invalid", RED_TAG),
    "wrong_key": ("Wrong key", RED_TAG),
    "tampered": ("Tampered", RED_TAG),
}
LOG_COLORS = {
    "Light": {"info": "#5F5E5A", "ok": "#3B6D11", "bad": "#A32D2D", "warn": "#854F0B"},
    "Dark": {"info": "#c8c6bd", "ok": "#97C459", "bad": "#F09595", "warn": "#EF9F27"},
}
DEMO_PW = "demo1234"
LOG_FILE = os.path.join(database.BASE, "lawsecure_log.txt")
R = 8

class LawSecure(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("light")
        self.title("LawSecure")
        self.geometry("1100x740")
        self.minsize(980, 620)
        self.configure(fg_color=BG)
        self.user = None
        self.priv = None
        self.plain = {}
        self.status = {}
        self.current = None
        self.nav_btns = {}
        self.sent_keys = {}
        self.last_send = None
        self.last_receive = None

        self.main = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.main.pack(fill="both", expand=True)
        self.main.grid_columnconfigure(1, weight=1)
        self.main.grid_rowconfigure(0, weight=1)
        self.build_log()
        with open(LOG_FILE, "w", encoding="utf-8") as f:
            f.write(f"=== LawSecure session started {datetime.now():%Y-%m-%d %H:%M:%S} ===\n")
        self.show_login()

    # Security Log
    def build_log(self):
        panel = ctk.CTkFrame(self, corner_radius=0, fg_color=LOG_BG)
        self.log_panel = panel
        ctk.CTkFrame(panel, height=1, fg_color=BORDER, corner_radius=0).pack(fill="x")
        head = ctk.CTkFrame(panel, fg_color="transparent")
        head.pack(fill="x", padx=16, pady=(8, 0))
        ctk.CTkLabel(head, text="SECURITY LOG", text_color=MUTED, font=ctk.CTkFont(size=11)).pack(side="left")
        for text, width, cmd in (("Clear", 56, self.clear_log), ("Open log file", 100, self.open_log_file),
                                  ("Full crypto detail", 130, self.show_crypto_detail),
                                  ("Verify a password", 130, self.show_password_check)):
            ctk.CTkButton(head, text=text, width=width, height=24, corner_radius=6, fg_color="transparent",
                          border_width=1, border_color=BORDER, text_color=MUTED, hover_color=HOVER,
                          font=ctk.CTkFont(size=12), command=cmd).pack(side="right", padx=(6, 0))
        self.box = ctk.CTkTextbox(panel, height=150, fg_color=LOG_BG, text_color=MUTED, wrap="word",
                                  font=ctk.CTkFont(family="Consolas", size=12))
        self.box.pack(fill="x", padx=10, pady=(2, 8))
        self.apply_log_colors()
        self.box.configure(state="disabled")

    def apply_log_colors(self):
        for name, color in LOG_COLORS[ctk.get_appearance_mode()].items():
            self.box.tag_config(name, foreground=color)

    def log(self, tag, msg, level="info", detail=None):
        self.after(0, self._log, tag, msg, level, detail)

    def _log(self, tag, msg, level, detail=None):
        line = f"{datetime.now():%H:%M:%S}  [{tag}] {msg}\n"
        self.box.configure(state="normal")
        self.box.insert("end", line, level)
        self.box.configure(state="disabled")
        self.box.see("end")
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%Y-%m-%d} {line}")
            if detail:
                f.write(f"    {detail}\n")

    def clear_log(self):
        self.box.configure(state="normal")
        self.box.delete("1.0", "end")
        self.box.configure(state="disabled")

    def open_log_file(self):
        if not os.path.exists(LOG_FILE):
            return self.log("info", "No log file yet")
        self.open_path(LOG_FILE)

    # Full Detail View - Encryption / Decryption
    def send_detail_text(self):
        if not self.last_send:
            return "No file has been sent yet this session."
        d, b = self.last_send, self.last_send["blob"]
        return "\n".join([
            f'File: "{d["filename"]}"   lawyer/client: {d["sender"]}  ->  {d["recipient"]}', "",
            "1) Hash the document (SHA-256)", f"   {b['doc_hash'].hex()}", "",
            "2) Sign that hash with the sender's RSA private key (RSA-PSS)",
            f"   signature ({len(b['signature'])} bytes): {b['signature'].hex()}", "",
            "3) Generate a one-time AES-256 key for this file only",
            f"   aes_key: {b['aes_key'].hex()}", "",
            "4) Encrypt the document with that key (AES-256-GCM)",
            f"   nonce: {b['nonce'].hex()}", f"   tag:   {b['tag'].hex()}",
            f"   ciphertext ({len(b['ciphertext'])} bytes): {b['ciphertext'][:48].hex()}...", "",
            "5) Wrap the AES key with the recipient's RSA public key (RSA-OAEP)",
            f"   wrapped key: {b['aes_encrypted'].hex()}", "",
            "Stored on the server: signature, wrapped key, ciphertext, nonce, tag.",
            "The plain AES key above is never stored; it is shown here only for this demo.",
        ])

    def receive_detail_text(self):
        if not self.last_receive:
            return "No file has been opened yet this session."
        d = self.last_receive
        rec, det, status = d["record"], d["details"], d["status"]
        lines = [f'File: "{d["filename"]}"   <-  {d["sender"]}', "",
                 "1) Unwrap the AES key with the recipient's RSA private key"]
        if not det.get("aes_key"):
            lines += ["   FAILED: this private key could not unwrap the stored key. Access denied."]
            return "\n".join(lines)
        original = self.sent_keys.get(rec["id"])
        match = "  (matches the key generated when it was sent)" if original and original == det["aes_key"] else ""
        lines += [f"   unwrapped aes_key: {det['aes_key'].hex()}{match}", "",
                  "2) Decrypt with AES-256-GCM and check the authentication tag"]
        if status == "integrity_failed":
            lines += ["   FAILED: the tag did not match. The stored file was modified. No plaintext released."]
            return "\n".join(lines)
        lines += [f"   nonce: {rec['nonce'].hex()}", f"   tag:   {rec['tag'].hex()}",
                  "   Tag check passed, file decrypted.", "",
                  "3) Recompute the SHA-256 hash of the decrypted document"]
        rh = det.get("recomputed_hash")
        lines += [f"   {rh.hex() if rh else '-'}"]
        if rec.get("doc_hash"):
            same = "  (matches the hash recorded when it was sent)" if rh == rec["doc_hash"] else "  (DOES NOT match the hash recorded when it was sent)"
            lines += [f"   recorded at send: {rec['doc_hash'].hex()}{same}"]
        lines += ["", "4) Verify the signature with the sender's RSA public key (RSA-PSS)",
                  f"   signature: {rec['signature'].hex()}"]
        if status == "signature_invalid":
            lines += ["   FAILED: signature does not match. Not signed by this sender. Content withheld."]
        else:
            lines += ["   Signature is valid.", "", "Result: access granted."]
        return "\n".join(lines)

    def show_crypto_detail(self):
        win = ctk.CTkToplevel(self)
        win.title("Full cryptographic detail")
        win.geometry("760x640")
        win.after(50, lambda: win.focus())
        ctk.CTkLabel(win, text="Full cryptographic detail — demo only, shows full key material",
                     font=ctk.CTkFont(size=13, weight="bold")).pack(anchor="w", padx=16, pady=(14, 2))
        ctk.CTkLabel(win, text="Covers the most recent file sent and the most recent file opened in this session.",
                     text_color=MUTED).pack(anchor="w", padx=16, pady=(0, 8))
        box = ctk.CTkTextbox(win, wrap="word", fg_color=FIELD, text_color=TEXT,
                             font=ctk.CTkFont(family="Consolas", size=12))
        box.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        content = ("SENDING  —  most recently sent file\n" + "-" * 62 + "\n" + self.send_detail_text()
                   + "\n\n\n" + "RECEIVING  —  most recently opened file\n" + "-" * 62 + "\n"
                   + self.receive_detail_text())
        box.insert("1.0", content)
        box.configure(state="disabled")

    # Password Verification 
    def show_password_check(self):
        users = database.list_users()
        win = ctk.CTkToplevel(self)
        win.title("Verify a password")
        win.geometry("560x460")
        win.after(50, lambda: win.focus())

        ctk.CTkLabel(win, text="Verify a password against a stored hash",
                     font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=16, pady=(16, 2))
        ctk.CTkLabel(win, text="Loads that account's salt and PBKDF2-HMAC-SHA256 hash from lawsecure.db, "
                               "hashes the password you type with the same salt and settings, and compares them.",
                     text_color=MUTED, wraplength=510, justify="left").pack(anchor="w", padx=16, pady=(0, 12))

        if not users:
            return ctk.CTkLabel(win, text="No accounts exist yet. Register one first.",
                                text_color=MUTED).pack(anchor="w", padx=16)

        names = [u["username"] for u in users]
        by_name = {u["username"]: u for u in users}

        row = ctk.CTkFrame(win, fg_color="transparent")
        row.pack(fill="x", padx=16)
        self.label(row, "Account").pack(anchor="w")
        picker = ctk.CTkOptionMenu(row, values=names, width=300, height=34, corner_radius=R,
                                   fg_color=FIELD, button_color=FIELD, button_hover_color=HOVER,
                                   text_color=TEXT, anchor="w")
        picker.pack(anchor="w", pady=(3, 10))

        self.label(win, "Stored salt").pack(anchor="w", padx=16)
        salt_box = ctk.CTkEntry(win, width=510, height=30, corner_radius=R, fg_color=FIELD,
                                border_color=BORDER, text_color=TEXT, state="readonly")
        salt_box.pack(padx=16, pady=(3, 8))
        self.label(win, "Stored password hash").pack(anchor="w", padx=16)
        hash_box = ctk.CTkEntry(win, width=510, height=30, corner_radius=R, fg_color=FIELD,
                                border_color=BORDER, text_color=TEXT, state="readonly")
        hash_box.pack(padx=16, pady=(3, 12))

        def fill(_=None):
            u = by_name[picker.get()]
            for box, value in ((salt_box, u["salt"].hex()), (hash_box, u["pw_hash"].hex())):
                box.configure(state="normal")
                box.delete(0, "end")
                box.insert(0, value)
                box.configure(state="readonly")
        picker.configure(command=fill)
        fill()

        self.label(win, "Password to test").pack(anchor="w", padx=16)
        pw_row, pw_entry = self.password_field(win, lambda: check(), width=300)
        pw_row.pack(anchor="w", padx=16, pady=(3, 10))

        result = ctk.CTkLabel(win, text="", wraplength=510, justify="left", font=ctk.CTkFont(size=13, weight="bold"))
        result.pack(anchor="w", padx=16, pady=(4, 0))
        computed_box = ctk.CTkLabel(win, text="", wraplength=510, justify="left", text_color=MUTED,
                                    font=ctk.CTkFont(family="Consolas", size=11))
        computed_box.pack(anchor="w", padx=16, pady=(4, 0))

        def check():
            u = by_name[picker.get()]
            match = C.verify_password(pw_entry.get(), u["salt"], u["pw_hash"])
            _, computed = C.hash_password(pw_entry.get(), u["salt"])
            computed_box.configure(text=f"Computed hash: {computed.hex()}")
            if match:
                result.configure(text="MATCH — this is the correct password for this account.", text_color=GREEN_TXT)
            else:
                result.configure(text="NO MATCH — this is not the correct password for this account.", text_color=RED_TXT)

        self.btn(win, "Check", check, width=100).pack(anchor="w", padx=16, pady=(4, 16))

    @staticmethod
    def open_path(path):
        if sys.platform.startswith("win"):
            os.startfile(path)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])

    # Helpers
    def run_bg(self, work, done):
        def target():
            try:
                result, err = work(), None
            except Exception as exc:
                result, err = None, exc
            self.after(0, lambda: done(result, err))
        threading.Thread(target=target, daemon=True).start()

    def clear_main(self):
        for w in self.main.winfo_children():
            w.destroy()

    def btn(self, parent, text, command, kind="primary", **kw):
        kw.setdefault("height", 34)
        if kind == "primary":
            return ctk.CTkButton(parent, text=text, command=command, corner_radius=R, fg_color=PRIMARY,
                                 hover_color=PRIMARY_HOVER, text_color=PRIMARY_TEXT,
                                 font=ctk.CTkFont(size=13, weight="bold"), **kw)
        return ctk.CTkButton(parent, text=text, command=command, corner_radius=R, fg_color="transparent",
                             border_width=1, border_color=BORDER, text_color=TEXT, hover_color=HOVER,
                             font=ctk.CTkFont(size=13), **kw)

    def label(self, parent, text, **kw):
        return ctk.CTkLabel(parent, text=text, text_color=kw.pop("color", MUTED),
                            font=ctk.CTkFont(size=12), anchor="w", **kw)

    def header(self, title, sub=""):
        ctk.CTkLabel(self.content, text=title, font=ctk.CTkFont(size=18, weight="bold"),
                     text_color=TEXT).pack(anchor="w")
        if sub:
            ctk.CTkLabel(self.content, text=sub, text_color=MUTED, wraplength=760,
                         justify="left").pack(anchor="w", pady=(2, 14))

    def divider(self, parent):
        ctk.CTkFrame(parent, height=1, fg_color=BORDER, corner_radius=0).pack(fill="x")

    def table_row(self, parent, cells, widths, header=False):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x")
        for i, (text, width) in enumerate(zip(cells, widths)):
            ctk.CTkLabel(row, text=text, width=width, anchor="w", text_color=MUTED if header else TEXT,
                         font=ctk.CTkFont(size=11 if header else 13)).grid(row=0, column=i, padx=6, pady=7)
        self.divider(parent)
        return row

    def tag(self, parent, key, width=150):
        text, (bg, fg) = STATUS[key]
        return ctk.CTkLabel(parent, text=text, width=width, height=22, corner_radius=6, fg_color=bg,
                            text_color=fg, font=ctk.CTkFont(size=11))

    def empty(self, title, body):
        ctk.CTkLabel(self.content, text=title, font=ctk.CTkFont(size=15, weight="bold"),
                     text_color=TEXT).pack(anchor="w", pady=(20, 2))
        ctk.CTkLabel(self.content, text=body, text_color=MUTED, wraplength=640, justify="left").pack(anchor="w")

    def password_field(self, parent, submit, width=300):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        entry = ctk.CTkEntry(row, show="•", width=width, height=34, corner_radius=R,
                             fg_color=FIELD, border_color=BORDER, text_color=TEXT)
        entry.pack()
        shown = {"on": False}

        def toggle():
            shown["on"] = not shown["on"]
            entry.configure(show="" if shown["on"] else "•")
            eye.configure(text_color=ACCENT_TEXT if shown["on"] else MUTED)

        eye = ctk.CTkButton(row, text="👁", width=30, height=26, corner_radius=6, fg_color=FIELD,
                            hover_color=FIELD, border_width=0, text_color=MUTED,
                            font=ctk.CTkFont(size=15), command=toggle)
        eye.place(relx=1.0, x=-6, rely=0.5, anchor="e")
        eye.lift()
        entry.bind("<Return>", lambda e: submit())
        return row, entry

    # Login Screen
    def show_login(self):
        self.user = self.priv = None
        self.plain, self.status, self.nav_btns = {}, {}, {}
        self.clear_main()
        self.mode = "Log in"
        self.log_panel.pack_forget()
        inner = ctk.CTkFrame(self.main, fg_color="transparent")
        inner.place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(inner, text="LawSecure", font=ctk.CTkFont(size=26, weight="bold"), text_color=TEXT).pack()
        ctk.CTkLabel(inner, text="Secure file sharing for law firms", text_color=MUTED).pack(pady=(0, 16))
        self.seg = ctk.CTkSegmentedButton(
            inner, values=["Log in", "Register"], command=self.set_mode, width=300, corner_radius=R,
            fg_color=FIELD, selected_color=("#e4e2da", "#3a3a37"), selected_hover_color=("#e4e2da", "#3a3a37"),
            unselected_color=FIELD, unselected_hover_color=HOVER, text_color=TEXT)
        self.seg.pack()
        self.seg.set("Log in")

        self.label(inner, "Username").pack(fill="x", pady=(12, 3))
        self.user_entry = ctk.CTkEntry(inner, width=300, height=34, corner_radius=R, fg_color=FIELD,
                                       border_color=BORDER, text_color=TEXT)
        self.user_entry.pack()
        self.label(inner, "Password").pack(fill="x", pady=(10, 3))
        pw_row, self.pw_entry = self.password_field(inner, self.submit)
        pw_row.pack()
        self.label(inner, "Role (register only)").pack(fill="x", pady=(10, 3))
        self.role_menu = ctk.CTkOptionMenu(inner, values=["Lawyer", "Client"], width=300, height=34,
                                           corner_radius=R, fg_color=FIELD, button_color=FIELD,
                                           button_hover_color=HOVER, text_color=TEXT, anchor="w")
        self.role_menu.pack()
        self.go_btn = self.btn(inner, "Log in", self.submit, width=300)
        self.go_btn.pack(pady=(16, 4))
        self.msg = ctk.CTkLabel(inner, text="", text_color=MUTED, wraplength=300)
        self.msg.pack()

        self.label(inner, "Demo accounts", color=MUTED).pack(pady=(10, 4))
        demo = ctk.CTkFrame(inner, fg_color="transparent")
        demo.pack()
        for label, name, role in (("Lawyer", "demo_lawyer", "Lawyer"), ("Client", "demo_client", "Client"),
                                  ("Client 2", "demo_client2", "Client")):
            self.btn(demo, label, lambda n=name, r=role: self.demo_login(n, r), kind="ghost",
                     width=96).pack(side="left", padx=3)
        self.label(inner, f"Password for demo accounts: {DEMO_PW}").pack(pady=(6, 0))
        self.user_entry.focus()

    def set_mode(self, value):
        self.mode = value
        self.go_btn.configure(text="Create account" if value == "Register" else "Log in")
        self.say("")

    def say(self, text, bad=False):
        try:
            self.msg.configure(text=text, text_color=RED_TXT if bad else MUTED)
        except Exception:
            pass

    def busy(self, on):
        try:
            self.go_btn.configure(state="disabled" if on else "normal")
        except Exception:
            pass
        if on:
            self.say("Working...")

    def submit(self):
        username, pw = self.user_entry.get().strip(), self.pw_entry.get()
        if not username or not pw:
            return self.say("Enter a username and password.", True)
        if self.mode == "Register":
            if len(pw) < database.MIN_PASSWORD_LENGTH:
                return self.say(f"Use a password of at least {database.MIN_PASSWORD_LENGTH} characters.", True)
            self.do_register(username, pw, self.role_menu.get(),
                             then=lambda: self.say("Account created. Log in to continue."))
        else:
            self.do_login(username, pw)

    def demo_login(self, username, role):
        if database.get_user(username):
            self.do_login(username, DEMO_PW)
        else:
            self.do_register(username, DEMO_PW, role, then=lambda: self.do_login(username, DEMO_PW))

    def do_register(self, username, pw, role, then):
        self.busy(True)

        def work():
            database.validate_new_user(username, pw, role.lower())
            self.log("auth", f'Registering "{username}" as {role.lower()}')
            salt, digest = C.hash_password(pw)
            self.log("auth", f"Password hashed with PBKDF2-HMAC-SHA256 ({C.PBKDF2_ITERATIONS:,} iterations)",
                     detail="plaintext password is never stored or logged")
            self.log("auth", f"Salt: {salt.hex()}")
            self.log("auth", f"Password hash: {digest.hex()}", "ok")
            public, private = C.generate_rsa_keys(pw)
            self.log("keys", f"RSA-2048 key pair generated. Fingerprint {C.fingerprint(public)}", "ok",
                     detail=f"full public key fingerprint (SHA-256): {C.fingerprint_full(public)}")
            self.log("keys", "Private key encrypted with your password (scrypt + AES-256)",
                     detail="stored encrypted; only the owner's password can unlock it")
            database.create_user(username, role.lower(), salt, digest, public, private)
            self.log("auth", f'Account created: "{username}" ({role.lower()})', "ok")

        def done(_, err):
            self.busy(False)
            if err:
                self.say(str(err), True)
            else:
                self.say("")
                then()
        self.run_bg(work, done)

    def do_login(self, username, pw):
        self.busy(True)

        def work():
            user = database.get_user(username)
            if not user or not C.verify_password(pw, user["salt"], user["pw_hash"]):
                self.log("auth", f'Login failed for "{username}"', "bad")
                raise ValueError("Wrong username or password.")
            self.log("auth", "Password verified: recomputed hash matches the stored hash", "ok")
            priv = C.load_rsa_private_key(user["enc_private_key"], pw)
            self.log("auth", f'{username} logged in as {user["role"]}', "ok")
            self.log("auth", f"Salt: {user['salt'].hex()}")
            self.log("auth", f"Password hash: {user['pw_hash'].hex()}")
            self.log("keys", "Private key unlocked with your password (kept in memory only)")
            return user, priv

        def done(result, err):
            if err:
                self.busy(False)
                return self.say(str(err), True)
            self.user, self.priv = result
            self.show_app()
        self.run_bg(work, done)

    # App
    def show_app(self):
        self.clear_main()
        self.log_panel.pack(side="bottom", fill="x", before=self.main)
        role = self.user["role"]
        side = ctk.CTkFrame(self.main, width=200, corner_radius=0, fg_color=SIDE)
        side.grid(row=0, column=0, sticky="nsew")
        side.grid_propagate(False)
        side.pack_propagate(False)
        ctk.CTkFrame(side, width=1, fg_color=BORDER, corner_radius=0).pack(side="right", fill="y")
        ctk.CTkLabel(side, text="LawSecure", font=ctk.CTkFont(size=17, weight="bold"),
                     text_color=TEXT).pack(anchor="w", padx=16, pady=(18, 0))
        ctk.CTkLabel(side, text=f"{self.user['username']} ({role})", text_color=MUTED,
                     font=ctk.CTkFont(size=12)).pack(anchor="w", padx=16, pady=(0, 16))

        if role == "lawyer":
            pages = {"Send file": self.page_send, "Sent files": self.page_sent, "Inbox": self.page_inbox,
                     "Clients": self.page_directory, "Demo tools": self.page_demo}
        else:
            pages = {"Inbox": self.page_inbox, "Send file": self.page_send, "Sent files": self.page_sent,
                     "Lawyers": self.page_directory, "Demo tools": self.page_demo}
        self.pages = pages
        self.nav_btns = {}
        for name in pages:
            b = ctk.CTkButton(side, text=name, anchor="w", height=32, corner_radius=6, fg_color="transparent",
                              text_color=MUTED, hover_color=HOVER, font=ctk.CTkFont(size=13),
                              command=lambda n=name: self.navigate(n))
            b.pack(fill="x", padx=(10, 11), pady=(36, 2) if name == "Demo tools" else 2)
            self.nav_btns[name] = b

        self.btn(side, "Log out", self.show_login, kind="ghost").pack(side="bottom", fill="x", padx=(10, 11), pady=14)
        ctk.CTkSwitch(side, text="Dark mode", command=self.toggle_theme, text_color=MUTED,
                      font=ctk.CTkFont(size=12), progress_color=PRIMARY).pack(side="bottom", anchor="w", padx=16, pady=4)

        self.content = ctk.CTkFrame(self.main, fg_color="transparent")
        self.content.grid(row=0, column=1, sticky="nsew", padx=26, pady=20)
        n = self.unread()
        if n:
            self.log("notify", f"You have {n} new file(s) waiting in your inbox", "ok")
        self.navigate(next(iter(pages)))

    def toggle_theme(self):
        ctk.set_appearance_mode("dark" if ctk.get_appearance_mode() == "Light" else "light")
        self.apply_log_colors()

    def unread(self):
        return sum(1 for f in database.inbox(self.user["id"]) if not f["opened"] and not f["tampered"])

    def navigate(self, name):
        self.current = name
        for w in self.content.winfo_children():
            w.destroy()
        for n, b in self.nav_btns.items():
            on = n == name
            b.configure(fg_color=ACCENT_BG if on else "transparent", text_color=ACCENT_TEXT if on else MUTED,
                        font=ctk.CTkFont(size=13, weight="bold" if on else "normal"))
        if "Inbox" in self.nav_btns:
            n = self.unread()
            self.nav_btns["Inbox"].configure(text=f"Inbox ({n} new)" if n else "Inbox")
        self.pages[name]()

    # Lawyer
    def page_send(self):
        self.header("Send a secure file",
                    "The file is signed with your private key and encrypted with AES-256-GCM. The key is wrapped for the recipient.")
        other = "client" if self.user["role"] == "lawyer" else "lawyer"
        clients = [u["username"] for u in database.list_users(other)]
        if not clients:
            return self.empty(f"No {other}s yet", f"Register a {other} account on the login screen, then come back.")
        self.chosen = None
        form = ctk.CTkFrame(self.content, fg_color="transparent")
        form.pack(anchor="w")
        self.label(form, "Recipient").grid(row=0, column=0, sticky="w")
        self.label(form, "File").grid(row=0, column=1, sticky="w", padx=12)
        self.recipient = ctk.CTkOptionMenu(form, values=clients, width=200, height=34, corner_radius=R,
                                           fg_color=FIELD, button_color=FIELD, button_hover_color=HOVER,
                                           text_color=TEXT, anchor="w")
        self.recipient.grid(row=1, column=0, pady=(3, 0))
        self.file_label = ctk.CTkLabel(form, text="No file chosen", width=280, height=34, anchor="w",
                                       corner_radius=R, fg_color=FIELD, text_color=MUTED)
        self.file_label.grid(row=1, column=1, padx=12, pady=(3, 0))
        self.btn(form, "Browse", self.browse, kind="ghost", width=90).grid(row=1, column=2, pady=(3, 0))
        self.send_btn = self.btn(self.content, "Sign, encrypt and send", self.send_file, width=210)
        self.send_btn.pack(anchor="w", pady=(16, 6))
        self.send_msg = ctk.CTkLabel(self.content, text="", text_color=MUTED)
        self.send_msg.pack(anchor="w", pady=(0, 10))
        self.sent_table(self.content, limit=4)

    def browse(self):
        path = filedialog.askopenfilename(title="Choose a file to send")
        if path:
            self.chosen = path
            self.file_label.configure(text="  " + os.path.basename(path), text_color=TEXT)

    def send_file(self):
        if not self.chosen:
            return self.send_msg.configure(text="Choose a file to send.", text_color=RED_TXT)
        path, name = self.chosen, self.recipient.get()
        self.send_btn.configure(state="disabled")
        self.send_msg.configure(text="Working...", text_color=MUTED)

        def work():
            recipient = database.get_user(name)
            with open(path, "rb") as f:
                doc = f.read()
            self.log("confidentiality", f'Sending "{os.path.basename(path)}" ({len(doc):,} bytes) to {name}')
            blob = C.send(self.priv, recipient["public_key"], doc, self.log)
            new_id = database.add_file(self.user, recipient["id"], os.path.basename(path), blob)
            self.log("access", "Ciphertext and metadata stored on the server", "ok")
            self.log("notify", f"{name} notified: new file in inbox", "ok")
            self.sent_keys[new_id] = blob["aes_key"]
            self.last_send = {"filename": os.path.basename(path), "sender": self.user["username"],
                              "recipient": name, "blob": blob}

        def done(_, err):
            if err:
                self.send_btn.configure(state="normal")
                self.log("access", str(err), "bad")
                self.send_msg.configure(text=str(err), text_color=RED_TXT)
            else:
                self.navigate("Send file")
                self.send_msg.configure(text=f"Sent securely to {name}.", text_color=GREEN_TXT)
        self.run_bg(work, done)

    def sent_table(self, parent, limit=None):
        files = database.sent(self.user["id"])
        if limit:
            files = files[:limit]
        if not files:
            return ctk.CTkLabel(parent, text="Nothing sent yet. Files you send will be listed here.",
                                text_color=MUTED).pack(anchor="w")
        w = [220, 110, 150, 130]
        box = ctk.CTkFrame(parent, fg_color="transparent")
        box.pack(fill="x")
        self.table_row(box, ["File", "To", "Sent", "SHA-256"], w, header=True)
        for f in files:
            row = self.table_row(box, [f["filename"], f["recipient"], f["created"], C.short(f["doc_hash"], 6)], w)
            key = "tampered" if f["tampered"] else ("opened" if f["opened"] else "delivered")
            self.tag(row, key, 90).grid(row=0, column=4, padx=6)

    def page_sent(self):
        self.header("Sent files", "Only encrypted copies are stored on the server.")
        self.sent_table(self.content)

    def page_directory(self):
        role = "client" if self.user["role"] == "lawyer" else "lawyer"
        self.header("Clients" if role == "client" else "Lawyers",
                    "Public keys are shared openly. Private keys never leave their owner, and are stored encrypted.")
        users = database.list_users(role)
        if not users:
            return self.empty("No accounts yet", f"No {role} has registered yet.")
        w = [200, 100, 360]
        box = ctk.CTkFrame(self.content, fg_color="transparent")
        box.pack(fill="x")
        self.table_row(box, ["Username", "Role", "Public key fingerprint"], w, header=True)
        for u in users:
            self.table_row(box, [u["username"], u["role"], C.fingerprint(u["public_key"])], w)

    # Clients
    def page_inbox(self):
        self.header("Inbox", "Opening a file unwraps the key, decrypts it, and verifies the sender's signature.")
        files = database.inbox(self.user["id"])
        self.recheck_opened(files)
        if not files:
            return self.empty("No files yet", "Files sent to you will appear here.")
        w = [200, 90, 140]
        sf = ctk.CTkScrollableFrame(self.content, fg_color="transparent", height=120)
        sf.pack(fill="both", expand=True)
        self.table_row(sf, ["File", "From", "Received"], w, header=True)
        for f in files:
            if f["tampered"]:
                key = "tampered"
            else:
                key = self.status.get(f["id"]) or ("opened" if f["opened"] else "new")
            row = self.table_row(sf, [f["filename"], f["sender"], f["created"]], w)
            self.tag(row, key).grid(row=0, column=3, padx=6)
            if f["tampered"]:
                self.btn(row, "Blocked", None, kind="ghost", width=140, height=26,
                         state="disabled").grid(row=0, column=4, padx=3)
            elif key == "verified" and f["id"] in self.plain:
                self.btn(row, "Open", lambda i=f["id"]: self.launch(i), kind="ghost", width=70, height=26).grid(row=0, column=4, padx=3)
                self.btn(row, "Save copy", lambda i=f["id"]: self.save_copy(i), kind="ghost", width=90, height=26).grid(row=0, column=5, padx=3)
            else:
                self.btn(row, "Decrypt and open", lambda r=f: self.open_file(r), kind="ghost", width=140, height=26).grid(row=0, column=4, padx=3)

    def recheck_opened(self, files):
        for f in files:
            if f["verify_status"] != "verified":
                continue
            sender = database.get_user_by_id(f["sender_id"])
            _, status, _ = C.receive(self.priv, sender["public_key"], f, f["ciphertext"])
            if status != "verified":
                database.record_verification(f["id"], status)
                self.plain.pop(f["id"], None)
                self.status[f["id"]] = status
                f.update(verify_status=status, opened=False, tampered=True)
                self.log("integrity", f'"{f["filename"]}" no longer verifies: access blocked', "bad")

    def open_file(self, rec, demo=False):
        def work():
            sender = database.get_user_by_id(rec["sender_id"])
            self.log("confidentiality", f'Opening "{rec["filename"]}" from {sender["username"]}')
            return C.receive(self.priv, sender["public_key"], rec, rec["ciphertext"], self.log)

        def done(result, err):
            if err:
                self.log("access", f"Could not open file: {err}", "bad")
                return
            plain, status, details = result
            self.last_receive = {"filename": rec["filename"], "sender": rec["sender"],
                                 "record": rec, "status": status, "details": details}
            if demo:
                self.demo_msg.configure(text=f"Result: {STATUS[status][0]}",
                                        text_color=GREEN_TXT if status == "verified" else RED_TXT)
                return
            self.status[rec["id"]] = status
            if plain is None:
                self.plain.pop(rec["id"], None)
            if plain is not None:
                self.plain[rec["id"]] = (rec["filename"], plain)
                self.log("access", "Access granted: use Open or Save copy", "ok")
            else:
                self.log("access", "Access denied: the file was not released", "bad")
            database.record_verification(rec["id"], status)
            self.navigate("Inbox")
        self.run_bg(work, done)

    def launch(self, file_id):
        name, data = self.plain[file_id]
        path = os.path.join(tempfile.gettempdir(), "lawsecure_" + os.path.basename(name))
        with open(path, "wb") as f:
            f.write(data)
        self.open_path(path)
        self.log("access", f'Decrypted copy opened: "{name}"', "ok")

    def save_copy(self, file_id):
        name, data = self.plain[file_id]
        path = filedialog.asksaveasfilename(initialfile=name, title="Save decrypted copy")
        if path:
            with open(path, "wb") as f:
                f.write(data)
            self.log("access", f"Decrypted copy saved to {path}", "ok")

    # Demo Tools Page
    def page_demo(self):
        self.header("Demo tools",
                    "For the presentation only. A real deployment would not include these. Tampering is permanent: send the file again to restore it.")
        files = database.all_files()
        if not files:
            return self.empty("No files on the server", "Send a file first, then use these tools on it.")
        self.demo_files = {f"#{f['id']}  {f['filename']}  ({f['sender']} to {f['recipient']})": f["id"] for f in files}
        self.demo_pick = ctk.CTkOptionMenu(self.content, values=list(self.demo_files), width=520, height=34,
                                           corner_radius=R, fg_color=FIELD, button_color=FIELD,
                                           button_hover_color=HOVER, text_color=TEXT, anchor="w")
        self.demo_pick.pack(anchor="w", pady=(0, 12))
        tools = (
            ("Flip a byte in the ciphertext", "Integrity: the GCM tag check should fail.", self.demo_flip),
            ("Replace content, keep signature", "Authenticity: decryption works, the signature check should fail.", self.demo_forge),
            ("Try to open with my key", "Confidentiality: the file bypasses the inbox filter. Only the recipient's key can unwrap it.", self.demo_try),
        )
        for label, note, command in tools:
            row = ctk.CTkFrame(self.content, fg_color="transparent")
            row.pack(fill="x", pady=4)
            self.btn(row, label, command, kind="ghost", width=250).pack(side="left")
            ctk.CTkLabel(row, text=note, text_color=MUTED, wraplength=460, justify="left").pack(side="left", padx=14)
        self.demo_msg = ctk.CTkLabel(self.content, text="", text_color=MUTED)
        self.demo_msg.pack(anchor="w", pady=14)

    def demo_record(self):
        return database.get_file(self.demo_files[self.demo_pick.get()])

    def demo_flip(self):
        rec = self.demo_record()
        self.plain.pop(rec["id"], None)
        self.status.pop(rec["id"], None)
        data, index = C.flip_byte(rec["ciphertext"])
        database.write_cipher(rec["id"], data)
        self.log("integrity", f'DEMO: byte {index} of "{rec["filename"]}" flipped on the server', "warn")
        self.demo_msg.configure(text="Ciphertext modified. Open the file as its recipient to see it rejected.", text_color=AMBER_TXT)

    def demo_forge(self):
        rec = self.demo_record()
        self.plain.pop(rec["id"], None)
        self.status.pop(rec["id"], None)
        recipient = database.get_user_by_id(rec["recipient_id"])
        forged = C.forge_content(recipient["public_key"])
        database.write_cipher(rec["id"], forged["ciphertext"])
        database.replace_crypto(rec["id"], forged["aes_encrypted"], forged["nonce"], forged["tag"])
        self.log("authenticity", f'DEMO: content of "{rec["filename"]}" replaced, original signature kept', "warn")
        self.demo_msg.configure(text="Content replaced. Open the file as its recipient to see the signature fail.", text_color=AMBER_TXT)

    def demo_try(self):
        rec = self.demo_record()
        if rec["recipient_id"] != self.user["id"]:
            self.log("access", f'DEMO: {self.user["username"]} is not the recipient of "{rec["filename"]}" and would not see it in an inbox', "warn")
        self.open_file(rec, demo=True)

if __name__ == "__main__":
    database.init()
    LawSecure().mainloop()