#!/usr/bin/env python3
"""Password manager that stores everything in one encrypted .enc file.

Requires Python 3.9+ and:  pip install cryptography
Run with:                  python password_manager.py
"""

import base64
import csv
import json
import os
import secrets
import string
import struct
import sys
import tempfile
import time
import tkinter as tk
import unicodedata
import uuid
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    sys.exit("Missing dependency. Install it with:  pip install cryptography")

APP_NAME = "Password Manager"
CONFIG_PATH = Path.home() / ".password_manager.json"  # holds no secrets
AUTO_LOCK_SECONDS = 5 * 60
CLIPBOARD_SECONDS = 20
MIN_MASTER_LENGTH = 10
FIELDS = ("name", "url", "username", "password", "notes")


def resource_path(relative_path):
    base_path = getattr(sys, "_MEIPASS", Path(__file__).resolve().parent)
    return Path(base_path) / relative_path


# ---------------------------------------------------------------- encryption

MAGIC = b"PWMG"
VERSION = 1
HEADER = struct.Struct(">4sBBBB16s")  # magic, version, log2(n), r, p, salt
NONCE_SIZE = 12
LOG_N, R, P = 17, 8, 1                # scrypt cost, about 128 MB of memory


class VaultError(Exception):
    pass


def derive_key(password, salt, log_n, r, p):
    data = unicodedata.normalize("NFC", password).encode("utf-8")
    return Scrypt(salt=salt, length=32, n=2 ** log_n, r=r, p=p).derive(data)


class Vault:
    """Entries held in memory, saved as AES-256-GCM encrypted JSON."""

    def __init__(self, path, key, header, entries):
        self.path = Path(path)
        self._key = key
        self._header = header
        self.entries = entries

    @classmethod
    def create(cls, path, password):
        salt = os.urandom(16)
        header = HEADER.pack(MAGIC, VERSION, LOG_N, R, P, salt)
        vault = cls(path, derive_key(password, salt, LOG_N, R, P), header, [])
        vault.save()
        return vault

    @classmethod
    def open(cls, path, password):
        blob = Path(path).read_bytes()
        if len(blob) < HEADER.size + NONCE_SIZE + 16:
            raise VaultError("This file is not a password vault.")
        header = blob[:HEADER.size]
        magic, version, log_n, r, p, salt = HEADER.unpack(header)
        if magic != MAGIC:
            raise VaultError("This file is not a password vault.")
        if version != VERSION:
            raise VaultError("This vault was made by a different version.")
        # Bound the cost so a tampered file cannot exhaust memory.
        if not (14 <= log_n <= 20 and 1 <= r <= 16 and 1 <= p <= 4):
            raise VaultError("The vault header is damaged.")
        key = derive_key(password, salt, log_n, r, p)
        nonce = blob[HEADER.size:HEADER.size + NONCE_SIZE]
        try:
            plain = AESGCM(key).decrypt(
                nonce, blob[HEADER.size + NONCE_SIZE:], header)
        except InvalidTag:
            raise VaultError("Wrong master password, or the file is damaged.")
        return cls(path, key, header, json.loads(plain)["entries"])

    def save(self):
        nonce = os.urandom(NONCE_SIZE)  # must be fresh on every save
        plain = json.dumps({"entries": self.entries}).encode("utf-8")
        blob = self._header + nonce + AESGCM(self._key).encrypt(
            nonce, plain, self._header)
        if self.path.exists():
            write_atomic(Path(str(self.path) + ".bak"), self.path.read_bytes())
        write_atomic(self.path, blob)

    def change_password(self, old, new):
        salt = HEADER.unpack(self._header)[5]
        log_n, r, p = HEADER.unpack(self._header)[2:5]
        if not secrets.compare_digest(derive_key(old, salt, log_n, r, p), self._key):
            raise VaultError("The current master password is wrong.")
        salt = os.urandom(16)
        previous = self._key, self._header
        self._key = derive_key(new, salt, LOG_N, R, P)
        self._header = HEADER.pack(MAGIC, VERSION, LOG_N, R, P, salt)
        try:
            self.save()
        except OSError:
            self._key, self._header = previous
            raise
        # Do not leave a backup that the old password still opens.
        write_atomic(Path(str(self.path) + ".bak"), self.path.read_bytes())


def write_atomic(path, data):
    """Write to a temp file and swap it in, so a crash cannot corrupt data."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")  # mode 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


# ----------------------------------------------------------------------- CSV

# Column names used by this app, Chrome, Edge, Firefox, Bitwarden,
# LastPass, KeePass and 1Password exports.
ALIASES = {
    "name": ("name", "title", "account"),
    "url": ("url", "login_uri", "website", "web site", "uri"),
    "username": ("username", "login_username", "login name", "user", "email"),
    "password": ("password", "login_password"),
    "notes": ("notes", "note", "extra", "comments"),
}


def new_entry(**values):
    entry = {field: values.get(field, "") for field in FIELDS}
    entry["id"] = uuid.uuid4().hex
    return entry


def read_csv(path):
    """Return (entries, number_of_rows_skipped_for_having_no_password)."""
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            headers = {(h or "").strip().lower(): h for h in reader.fieldnames or []}
            columns = {
                field: next((headers[a] for a in names if a in headers), None)
                for field, names in ALIASES.items()
            }
            if not columns["password"]:
                raise VaultError("The CSV needs a header row with a password column.")
            entries, skipped = [], 0
            for row in reader:
                values = {f: (row.get(c) or "") if c else "" for f, c in columns.items()}
                if not values["password"]:
                    skipped += 1
                    continue
                if not values["name"]:
                    host = values["url"].split("//")[-1].split("/")[0]
                    values["name"] = host or values["username"] or "Untitled"
                entries.append(new_entry(**values))
    except UnicodeDecodeError:
        raise VaultError("The CSV is not UTF-8. Re-save it as 'CSV UTF-8'.")
    except csv.Error as error:
        raise VaultError(f"Could not read the CSV: {error}")
    return entries, skipped


def write_csv(path, entries):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(entries)


def merge(existing, incoming):
    """Append entries that are not exact duplicates; return how many."""
    seen = {tuple(e[f] for f in FIELDS) for e in existing}
    added = 0
    for entry in incoming:
        key = tuple(entry[f] for f in FIELDS)
        if key not in seen:
            seen.add(key)
            existing.append(entry)
            added += 1
    return added


# ---------------------------------------------------------------- generator

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"


def generate_password(length=20, symbols=True):
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append(SYMBOLS)
    alphabet = "".join(groups)
    while True:  # retry until every character type appears
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in groups):
            return password


# ----------------------------------------------------------------------- UI

THEMES = {
    "light": dict(bg="#f5f6f8", card="#ffffff", fg="#1c2028", muted="#626b7a",
                  border="#d8dce3", accent="#2f6feb", accent_hover="#2559c4",
                  hover="#e9ecf2", danger="#c62f3b"),
    "dark": dict(bg="#15171c", card="#1f232b", fg="#e8eaf0", muted="#9aa3b4",
                 border="#343a46", accent="#3d74e0", accent_hover="#5288f0",
                 hover="#2a2f3a", danger="#ff6b73"),
}


def load_config():
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        logo_path = resource_path("logo.ico")
        if logo_path.is_file():
            try:
                self.iconbitmap(str(logo_path))
            except tk.TclError:
                pass
        self.config_data = load_config()
        self.theme = self.config_data.get("theme", "dark")
        if self.theme not in THEMES:
            self.theme = "dark"
        self.vault = None
        self.copied = None
        self.clipboard_job = None
        self.screen = None
        self.last_activity = time.monotonic()

        self.title(APP_NAME)
        self.geometry("960x600")
        self.minsize(760, 480)
        self.style = ttk.Style(self)
        self.style.theme_use("clam")
        self.apply_theme()

        for event in ("<KeyPress>", "<ButtonPress>", "<Motion>", "<MouseWheel>"):
            self.bind_all(event, self.touch, add="+")
        for keys, action in (("<Control-n>", self.add_entry),
                             ("<Control-f>", self.focus_search),
                             ("<Control-l>", self.lock)):
            self.bind(keys, lambda _e, a=action: a() if self.vault else None)
        self.protocol("WM_DELETE_WINDOW", self.quit_app)
        self.show_login()
        self.after(1000, self.check_idle)

    # ---- theme

    def apply_theme(self):
        c = THEMES[self.theme]
        s = self.style
        base = tkfont.nametofont("TkDefaultFont")
        base.configure(size=10)
        family = base.actual("family")
        self.configure(bg=c["bg"])

        s.configure(".", background=c["bg"], foreground=c["fg"],
                    fieldbackground=c["card"], bordercolor=c["border"],
                    lightcolor=c["border"], darkcolor=c["border"],
                    troughcolor=c["bg"], focuscolor=c["accent"],
                    insertcolor=c["fg"], selectbackground=c["accent"],
                    selectforeground="#ffffff")
        s.configure("Card.TFrame", background=c["card"])
        s.configure("TLabel", background=c["bg"])
        s.configure("Muted.TLabel", foreground=c["muted"])
        s.configure("Title.TLabel", font=(family, 20, "bold"))
        s.configure("Card.TLabel", background=c["card"])
        s.configure("CardMuted.TLabel", background=c["card"], foreground=c["muted"])
        s.configure("Heading.TLabel", background=c["card"], font=(family, 15, "bold"))
        s.configure("Error.TLabel", foreground=c["danger"])

        for style, bg, hover, fg in (
                ("TButton", c["card"], c["hover"], c["fg"]),
                ("Accent.TButton", c["accent"], c["accent_hover"], "#ffffff"),
                ("Danger.TButton", c["card"], c["hover"], c["danger"])):
            s.configure(style, background=bg, foreground=fg, padding=(12, 6),
                        lightcolor=bg, darkcolor=bg)
            s.map(style,
                  background=[("disabled", c["bg"]), ("active", hover)],
                  foreground=[("disabled", c["muted"])],
                  lightcolor=[("active", hover)], darkcolor=[("active", hover)],
                  bordercolor=[("focus", c["accent"])])

        for style in ("TEntry", "TSpinbox"):
            s.configure(style, padding=6, foreground=c["fg"], arrowcolor=c["fg"])
            s.map(style, bordercolor=[("focus", c["accent"])],
                  lightcolor=[("focus", c["accent"])],
                  fieldbackground=[("readonly", c["card"])])
        s.configure("TCheckbutton", indicatorbackground=c["card"],
                    indicatorforeground=c["fg"])
        s.map("TCheckbutton", background=[("active", c["bg"])],
              indicatorbackground=[("selected", c["card"])])

        line = base.metrics("linespace")
        s.configure("Treeview", background=c["card"], fieldbackground=c["card"],
                    rowheight=line + 14, borderwidth=0)
        s.map("Treeview", background=[("selected", c["accent"])],
              foreground=[("selected", "#ffffff")])
        s.configure("Treeview.Heading", background=c["bg"], foreground=c["muted"],
                    padding=6, relief="flat")
        s.map("Treeview.Heading", background=[("active", c["hover"])])
        s.configure("Vertical.TScrollbar", background=c["card"], arrowcolor=c["muted"])
        s.map("Vertical.TScrollbar", background=[("active", c["hover"])])
        self.set_titlebar(self)

    def set_titlebar(self, window):
        """Match the Windows title bar to the theme; no effect elsewhere."""
        if sys.platform != "win32":
            return
        try:
            import ctypes
            window.update_idletasks()
            handle = ctypes.windll.user32.GetParent(window.winfo_id())
            value = ctypes.c_int(self.theme == "dark")
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                handle, 20, ctypes.byref(value), ctypes.sizeof(value))
        except (OSError, AttributeError):
            pass

    def toggle_theme(self):
        self.theme = "light" if self.theme == "dark" else "dark"
        self.apply_theme()
        self.save_config()
        self.theme_button.configure(text=self.theme_label())
        if self.vault:
            self.show_details()

    def theme_label(self):
        return "Light mode" if self.theme == "dark" else "Dark mode"

    def save_config(self):
        self.config_data["theme"] = self.theme
        try:
            CONFIG_PATH.write_text(json.dumps(self.config_data), encoding="utf-8")
        except OSError:
            pass  # preferences are a convenience only

    # ---- shared helpers

    def new_screen(self):
        if self.screen:
            self.screen.destroy()
        self.screen = ttk.Frame(self)
        self.screen.pack(fill="both", expand=True)
        return self.screen

    def dialog(self, title):
        window = tk.Toplevel(self)
        window.title(title)
        window.configure(bg=THEMES[self.theme]["bg"])
        window.transient(self)
        window.resizable(False, False)
        window.bind("<Escape>", lambda _e: window.destroy())
        body = ttk.Frame(window, padding=20)
        body.pack(fill="both", expand=True)
        self.set_titlebar(window)

        def grab():
            if window.winfo_exists():
                window.wait_visibility()
                window.grab_set()
        window.after(10, grab)
        return window, body

    def save_vault(self):
        try:
            self.vault.save()
            return True
        except OSError as error:
            messagebox.showerror("Could not save", str(error), parent=self)
            return False

    # ---- login

    def show_login(self, path=None):
        screen = self.new_screen()
        path = path or self.config_data.get("vault") or str(Path.home() / "passwords.enc")
        self.path_var = tk.StringVar(value=path)

        top = ttk.Frame(screen, padding=12)
        top.pack(fill="x")
        self.theme_button = ttk.Button(top, text=self.theme_label(),
                                       command=self.toggle_theme)
        self.theme_button.pack(side="right")

        box = ttk.Frame(screen)
        box.place(relx=0.5, rely=0.48, anchor="center", width=440)
        box.columnconfigure(0, weight=1)
        exists = Path(path).is_file()
        ttk.Label(box, text="Unlock your vault" if exists else "Create a vault",
                  style="Title.TLabel").grid(row=0, column=0, columnspan=2, sticky="w")
        hint = ("Enter your master password." if exists else
                "Choose a master password. It cannot be recovered if you forget it.")
        ttk.Label(box, text=hint, style="Muted.TLabel", wraplength=430).grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(2, 16))

        ttk.Label(box, text="Vault file").grid(row=2, column=0, sticky="w")
        entry = ttk.Entry(box, textvariable=self.path_var, state="readonly")
        entry.grid(row=3, column=0, sticky="ew", pady=(2, 4))
        ttk.Button(box, text="Open…", command=self.pick_existing).grid(
            row=3, column=1, padx=(6, 0))
        ttk.Button(box, text="New vault…", command=self.pick_new).grid(
            row=4, column=0, sticky="w", pady=(0, 12))

        ttk.Label(box, text="Master password").grid(row=5, column=0, sticky="w")
        password = ttk.Entry(box, show="•")
        password.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(2, 8))
        confirm = None
        if not exists:
            ttk.Label(box, text="Confirm master password").grid(row=7, column=0, sticky="w")
            confirm = ttk.Entry(box, show="•")
            confirm.grid(row=8, column=0, columnspan=2, sticky="ew", pady=(2, 8))

        error = ttk.Label(box, style="Error.TLabel", wraplength=430)
        error.grid(row=9, column=0, columnspan=2, sticky="w")

        def submit(_event=None):
            target = self.path_var.get()
            secret = password.get()
            if not exists:
                if len(secret) < MIN_MASTER_LENGTH:
                    error.configure(text=f"Use at least {MIN_MASTER_LENGTH} characters.")
                    return
                if secret != confirm.get():
                    error.configure(text="The passwords do not match.")
                    return
                if Path(target).exists():
                    error.configure(text="That file already exists. Use Open instead.")
                    return
            self.configure(cursor="watch")
            self.update_idletasks()
            try:
                opener = Vault.open if exists else Vault.create
                self.vault = opener(target, secret)
            except (VaultError, OSError, ValueError, KeyError) as problem:
                error.configure(text=str(problem))
                password.delete(0, "end")
                return
            finally:
                self.configure(cursor="")
            self.config_data["vault"] = str(self.vault.path)
            self.save_config()
            self.last_activity = time.monotonic()
            self.show_main()

        button = ttk.Button(box, text="Unlock" if exists else "Create vault",
                            style="Accent.TButton", command=submit)
        button.grid(row=10, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        for widget in filter(None, (password, confirm)):
            widget.bind("<Return>", submit)
        password.focus_set()

    def pick_existing(self):
        path = filedialog.askopenfilename(
            parent=self, title="Open vault",
            filetypes=[("Encrypted vault", "*.enc"), ("All files", "*.*")])
        if path:
            self.show_login(path)

    def pick_new(self):
        # confirmoverwrite is off because an existing vault is never replaced.
        path = filedialog.asksaveasfilename(
            parent=self, title="New vault", defaultextension=".enc",
            initialfile="passwords.enc", confirmoverwrite=False,
            filetypes=[("Encrypted vault", "*.enc")])
        if path:
            self.show_login(path)

    # ---- main screen

    def show_main(self):
        screen = self.new_screen()

        bar = ttk.Frame(screen, padding=(16, 14, 16, 10))
        bar.pack(fill="x")
        ttk.Button(bar, text="+ Add password", style="Accent.TButton",
                   command=self.add_entry).pack(side="left")
        for text, command in (("Import CSV", self.import_csv),
                              ("Export CSV", self.export_csv),
                              ("Master password", self.change_master)):
            ttk.Button(bar, text=text, command=command).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="Lock", command=self.lock).pack(side="right")
        self.theme_button = ttk.Button(bar, text=self.theme_label(),
                                       command=self.toggle_theme)
        self.theme_button.pack(side="right", padx=(0, 8))

        search_row = ttk.Frame(screen, padding=(16, 0, 16, 10))
        search_row.pack(fill="x")
        ttk.Label(search_row, text="Search").pack(side="left", padx=(0, 8))
        self.search_var = tk.StringVar()
        self.search_box = ttk.Entry(search_row, textvariable=self.search_var)
        self.search_box.pack(side="left", fill="x", expand=True)
        self.search_box.bind("<Escape>", lambda _e: self.search_var.set(""))

        self.status = ttk.Label(screen, style="Muted.TLabel", padding=(16, 8))
        self.status.pack(side="bottom", fill="x")

        body = ttk.Frame(screen, padding=(16, 0))
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=3)
        body.columnconfigure(2, weight=2, minsize=320)
        body.rowconfigure(0, weight=1)

        self.tree = ttk.Treeview(body, columns=("name", "username"),
                                 show="headings", selectmode="browse")
        self.tree.heading("name", text="Name", anchor="w")
        self.tree.heading("username", text="Username", anchor="w")
        self.tree.column("name", width=180)
        self.tree.column("username", width=200)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(body, command=self.tree.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=scroll.set)

        self.details = ttk.Frame(body, style="Card.TFrame", padding=18)
        self.details.grid(row=0, column=2, sticky="nsew", padx=(12, 0))

        self.tree.bind("<<TreeviewSelect>>", lambda _e: self.show_details())
        self.tree.bind("<Double-1>", lambda _e: self.edit_entry())
        self.tree.bind("<Return>", lambda _e: self.edit_entry())
        self.tree.bind("<Delete>", lambda _e: self.delete_entry())
        self.tree.bind("<Control-c>", lambda _e: self.copy_field("password"))
        self.tree.bind("<Control-b>", lambda _e: self.copy_field("username"))

        self.search_var.trace_add("write", lambda *_: self.refresh())
        self.refresh()
        self.search_box.focus_set()

    def refresh(self, select=None):
        select = select or (self.tree.selection() or (None,))[0]
        query = self.search_var.get().strip().casefold()
        self.tree.delete(*self.tree.get_children())
        shown = 0
        for e in sorted(self.vault.entries, key=lambda e: e["name"].casefold()):
            if query in f"{e['name']}\n{e['url']}\n{e['username']}".casefold():
                self.tree.insert("", "end", iid=e["id"],
                                 values=(e["name"], e["username"]))
                shown += 1
        if select and self.tree.exists(select):
            self.tree.selection_set(select)
            self.tree.see(select)
        total = len(self.vault.entries)
        self.status.configure(text=f"{shown} of {total} shown  •  {self.vault.path}")
        self.show_details()

    def selected(self):
        if not self.vault or not self.tree.selection():
            return None
        wanted = self.tree.selection()[0]
        return next((e for e in self.vault.entries if e["id"] == wanted), None)

    def show_details(self):
        for child in self.details.winfo_children():
            child.destroy()
        entry = self.selected()
        if not entry:
            text = ("Select an entry to see its details."
                    if self.vault.entries else
                    "Your vault is empty.\nAdd a password or import a CSV.")
            ttk.Label(self.details, text=text, style="CardMuted.TLabel",
                      justify="center").place(relx=0.5, rely=0.4, anchor="center")
            return

        self.details.columnconfigure(0, weight=1)
        ttk.Label(self.details, text=entry["name"], style="Heading.TLabel",
                  wraplength=280).grid(row=0, column=0, columnspan=3,
                                       sticky="w", pady=(0, 10))
        row = 1
        for field, label in (("username", "Username"), ("password", "Password"),
                             ("url", "Website")):
            ttk.Label(self.details, text=label, style="CardMuted.TLabel").grid(
                row=row, column=0, sticky="w")
            box = ttk.Entry(self.details, width=14)
            box.insert(0, entry[field])
            box.configure(state="readonly", show="•" if field == "password" else "")
            box.grid(row=row + 1, column=0, sticky="ew", pady=(2, 8))
            ttk.Button(self.details, text="Copy", width=5,
                       command=lambda f=field: self.copy_field(f)).grid(
                row=row + 1, column=2, sticky="n", pady=(2, 0), padx=(6, 0))
            if field == "password":
                self.add_reveal(self.details, box).grid(
                    row=row + 1, column=1, sticky="n", pady=(2, 0), padx=(6, 0))
            row += 2

        if entry["notes"]:
            ttk.Label(self.details, text="Notes", style="CardMuted.TLabel").grid(
                row=row, column=0, sticky="w")
            notes = self.text_box(self.details, height=4)
            notes.insert("1.0", entry["notes"])
            notes.configure(state="disabled")
            notes.grid(row=row + 1, column=0, columnspan=3, sticky="ew", pady=(2, 8))

        actions = ttk.Frame(self.details, style="Card.TFrame")
        actions.grid(row=row + 2, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Button(actions, text="Edit", command=self.edit_entry).pack(side="left")
        ttk.Button(actions, text="Delete", style="Danger.TButton",
                   command=self.delete_entry).pack(side="left", padx=(8, 0))

    def add_reveal(self, parent, box):
        button = ttk.Button(parent, text="Show", width=5)

        def toggle():
            hidden = bool(str(box.cget("show")))
            box.configure(show="" if hidden else "•")
            button.configure(text="Hide" if hidden else "Show")
        button.configure(command=toggle)
        return button

    def text_box(self, parent, height):
        c = THEMES[self.theme]
        return tk.Text(parent, height=height, width=30, wrap="word",
                       font="TkDefaultFont", bg=c["card"], fg=c["fg"],
                       insertbackground=c["fg"], relief="flat", padx=6, pady=6,
                       highlightthickness=1, highlightbackground=c["border"],
                       highlightcolor=c["accent"])

    def focus_search(self):
        self.search_box.focus_set()
        self.search_box.select_range(0, "end")

    # ---- entries

    def add_entry(self):
        self.entry_dialog()

    def edit_entry(self):
        entry = self.selected()
        if entry:
            self.entry_dialog(entry)

    def entry_dialog(self, entry=None):
        window, body = self.dialog("Edit password" if entry else "Add password")
        body.columnconfigure(0, weight=1)
        boxes = {}
        row = 0
        for field, label in (("name", "Name"), ("url", "Website"),
                             ("username", "Username"), ("password", "Password")):
            ttk.Label(body, text=label).grid(row=row, column=0, sticky="w")
            box = ttk.Entry(body, width=40, show="•" if field == "password" else "")
            box.insert(0, entry[field] if entry else "")
            box.grid(row=row + 1, column=0, sticky="ew", pady=(2, 8))
            boxes[field] = box
            row += 2
        self.add_reveal(body, boxes["password"]).grid(
            row=row - 1, column=1, sticky="n", padx=(6, 0), pady=(2, 0))

        options = ttk.Frame(body)
        options.grid(row=row, column=0, columnspan=2, sticky="w", pady=(0, 10))
        length = tk.IntVar(value=20)
        symbols = tk.BooleanVar(value=True)

        def generate():
            try:
                size = min(max(length.get(), 8), 128)
            except tk.TclError:
                size = 20
            length.set(size)
            boxes["password"].delete(0, "end")
            boxes["password"].insert(0, generate_password(size, symbols.get()))

        ttk.Button(options, text="Generate", command=generate).pack(side="left")
        ttk.Label(options, text="Length").pack(side="left", padx=(10, 4))
        ttk.Spinbox(options, from_=8, to=128, textvariable=length,
                    width=4).pack(side="left")
        ttk.Checkbutton(options, text="Symbols", variable=symbols).pack(
            side="left", padx=(10, 0))

        ttk.Label(body, text="Notes").grid(row=row + 1, column=0, sticky="w")
        notes = self.text_box(body, height=4)
        notes.insert("1.0", entry["notes"] if entry else "")
        notes.grid(row=row + 2, column=0, columnspan=2, sticky="ew", pady=(2, 8))
        error = ttk.Label(body, style="Error.TLabel")
        error.grid(row=row + 3, column=0, sticky="w")

        def save(_event=None):
            values = {f: b.get() for f, b in boxes.items()}
            values["name"] = values["name"].strip()
            values["notes"] = notes.get("1.0", "end-1c")
            if not values["name"] or not values["password"]:
                error.configure(text="Name and password are required.")
                return
            if entry:
                old = dict(entry)
                entry.update(values)
                if not self.save_vault():
                    entry.update(old)
                    return
                saved = entry
            else:
                saved = new_entry(**values)
                self.vault.entries.append(saved)
                if not self.save_vault():
                    self.vault.entries.remove(saved)
                    return
            window.destroy()
            self.search_var.set("")
            self.refresh(select=saved["id"])

        buttons = ttk.Frame(body)
        buttons.grid(row=row + 4, column=0, columnspan=2, sticky="e")
        ttk.Button(buttons, text="Cancel", command=window.destroy).pack(side="left")
        ttk.Button(buttons, text="Save", style="Accent.TButton",
                   command=save).pack(side="left", padx=(8, 0))
        for box in boxes.values():
            box.bind("<Return>", save)
        boxes["name"].focus_set()

    def delete_entry(self):
        entry, vault = self.selected(), self.vault
        if not entry:
            return
        if not messagebox.askyesno(
                "Delete password", f"Delete “{entry['name']}”?", parent=self):
            return
        if self.vault is not vault:  # auto-locked while the box was open
            return
        index = vault.entries.index(entry)
        del vault.entries[index]
        if not self.save_vault():
            vault.entries.insert(index, entry)
        self.refresh()

    # ---- clipboard

    def copy_field(self, field):
        entry = self.selected()
        if not entry or not entry[field]:
            return
        self.clipboard_clear()
        self.clipboard_append(entry[field])
        self.copied = entry[field]
        if self.clipboard_job:
            self.after_cancel(self.clipboard_job)
        self.clipboard_job = self.after(CLIPBOARD_SECONDS * 1000, self.clear_clipboard)
        label = {"url": "Website"}.get(field, field.capitalize())
        self.status.configure(
            text=f"{label} copied. Clipboard clears in {CLIPBOARD_SECONDS} seconds.")

    def clear_clipboard(self):
        """Clear the clipboard only if it still holds what this app copied."""
        if self.copied is None:
            return
        try:
            if self.clipboard_get() == self.copied:
                self.clipboard_clear()
                self.clipboard_append("")
        except tk.TclError:
            pass
        self.copied = None

    # ---- import, export, master password

    def import_csv(self):
        vault = self.vault
        path = filedialog.askopenfilename(
            parent=self, title="Import passwords",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")])
        if not path or self.vault is not vault:
            return
        try:
            incoming, skipped = read_csv(path)
        except (VaultError, OSError) as error:
            messagebox.showerror("Import failed", str(error), parent=self)
            return
        before = list(vault.entries)
        added = merge(vault.entries, incoming)
        if added and not self.save_vault():
            vault.entries[:] = before
            return
        self.refresh()
        messagebox.showinfo(
            "Import complete",
            f"Added: {added}\nDuplicates skipped: {len(incoming) - added}\n"
            f"Rows without a password: {skipped}\n\n"
            "The CSV still holds your passwords in plain text. "
            "Delete it once you have checked the import.", parent=self)

    def export_csv(self):
        vault = self.vault
        if not messagebox.askokcancel(
                "Export passwords",
                "The CSV will contain every password in plain text. Anyone who "
                "can open the file can read them.\n\nContinue?",
                icon="warning", parent=self):
            return
        path = filedialog.asksaveasfilename(
            parent=self, title="Export passwords", defaultextension=".csv",
            initialfile="passwords_export.csv", filetypes=[("CSV files", "*.csv")])
        if not path or self.vault is not vault:
            return
        try:
            write_csv(path, vault.entries)
        except OSError as error:
            messagebox.showerror("Export failed", str(error), parent=self)
            return
        self.status.configure(text=f"Exported {len(vault.entries)} entries to {path}")

    def change_master(self):
        window, body = self.dialog("Change master password")
        boxes = []
        for label in ("Current password", "New password", "Confirm new password"):
            ttk.Label(body, text=label).pack(anchor="w")
            box = ttk.Entry(body, show="•", width=36)
            box.pack(fill="x", pady=(2, 8))
            boxes.append(box)
        error = ttk.Label(body, style="Error.TLabel", wraplength=260)
        error.pack(anchor="w")

        def save(_event=None):
            old, new, again = (b.get() for b in boxes)
            if len(new) < MIN_MASTER_LENGTH:
                error.configure(text=f"Use at least {MIN_MASTER_LENGTH} characters.")
                return
            if new != again:
                error.configure(text="The new passwords do not match.")
                return
            try:
                self.vault.change_password(old, new)
            except (VaultError, OSError) as problem:
                error.configure(text=str(problem))
                return
            window.destroy()
            self.status.configure(text="Master password changed.")

        ttk.Button(body, text="Change password", style="Accent.TButton",
                   command=save).pack(anchor="e")
        for box in boxes:
            box.bind("<Return>", save)
        boxes[0].focus_set()

    # ---- locking

    def touch(self, _event=None):
        self.last_activity = time.monotonic()

    def check_idle(self):
        if self.vault and time.monotonic() - self.last_activity > AUTO_LOCK_SECONDS:
            self.lock()
        self.after(1000, self.check_idle)

    def lock(self):
        self.clear_clipboard()
        for child in self.winfo_children():
            if isinstance(child, tk.Toplevel):
                child.destroy()
        path = str(self.vault.path) if self.vault else None
        self.vault = None
        self.show_login(path)

    def quit_app(self):
        self.clear_clipboard()
        self.destroy()


def main():
    if sys.platform == "win32":
        try:  # crisp text on high-DPI screens
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (OSError, AttributeError):
            pass
    App().mainloop()


if __name__ == "__main__":
    main()
