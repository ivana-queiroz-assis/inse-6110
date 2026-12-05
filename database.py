import re
import sqlite3
from contextlib import closing
from pathlib import Path

# Initialization
BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "lawsecure.db"
SCHEMA_PATH = BASE / "schema.sql"

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD_LENGTH = 8
ROLES = ("lawyer", "client")
PACKAGE_FIELDS = ("signature", "aes_encrypted", "ciphertext", "tag", "nonce")
BLOCKED_STATUSES = ("integrity_failed", "signature_invalid", "wrong_key")

# Database and Query Initialization
_USERS = ("SELECT id, username, role, salt, password_hash AS pw_hash, public_key, "
          "encrypted_private_key AS enc_private_key, created_at FROM users ")

_FILES = (
    "SELECT f.id, f.owner_id AS sender_id, f.recipient_id, f.filename, f.ciphertext, "
    "f.encrypted_aes_key AS enc_key, f.nonce, f.tag, f.signature, f.created_at, "
    "strftime('%Y-%m-%d %H:%M', f.created_at, 'localtime') AS created, "
    "s.username AS sender, r.username AS recipient, "
    "(SELECT a.details FROM audit_log a WHERE a.file_id = f.id AND a.action = 'UPLOAD' "
    "   AND a.success = 1 ORDER BY a.id LIMIT 1) AS upload_details, "
    "(SELECT a.details FROM audit_log a WHERE a.file_id = f.id AND a.action = 'VERIFY' "
    "   ORDER BY a.id DESC LIMIT 1) AS last_verify "
    "FROM files f JOIN users s ON s.id = f.owner_id JOIN users r ON r.id = f.recipient_id "
)

# Connection to database
def get_connection(db_path=DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

# Database Initialization from schema.sql --> Table Creation
def init():
    with closing(get_connection()) as conn:
        conn.executescript(SCHEMA_PATH.read_text())
        conn.commit()

# Write an entry into the audit log
def log_event(conn, user_id, action, success, file_id=None, details=None) -> None:
    conn.execute(
        "INSERT INTO audit_log (user_id, action, file_id, success, details) VALUES (?, ?, ?, ?, ?)",
        (user_id, action, file_id, int(bool(success)), details),
    )
    conn.commit()

def _run(sql, args=()):
    with closing(get_connection()) as conn:
        rows = [dict(r) for r in conn.execute(sql, args).fetchall()]
        conn.commit()
        return rows
    
# Create Users
def create_user(username, role, salt, pw_hash, public_key, enc_private_key):
    with closing(get_connection()) as conn:
        try:
            cur = conn.execute(
                "INSERT INTO users (username, role, password_hash, salt, public_key, encrypted_private_key) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (username, role, pw_hash, salt, public_key, enc_private_key),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            raise ValueError("That username is taken. Try another.") from None
        log_event(conn, cur.lastrowid, "REGISTER", True)
        return cur.lastrowid

# Validate Users
def validate_new_user(username, password, role):
    """Raises ValueError if the account details are not acceptable."""
    if not USERNAME_RE.match(username):
        raise ValueError("Username must be 3-32 letters, digits, '_', '.' or '-'.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if role not in ROLES:
        raise ValueError("Role must be 'lawyer' or 'client'.")
    if get_user(username):
        raise ValueError("That username is taken. Try another.")
    
# Get Users & List them by IDs
def get_user(username):
    rows = _run(_USERS + "WHERE username = ?", (username.strip(),))
    return rows[0] if rows else None

def get_user_by_id(user_id):
    rows = _run(_USERS + "WHERE id = ?", (user_id,))
    return rows[0] if rows else None

def list_users(role=None):
    if role is None:
        return _run(_USERS + "ORDER BY username")
    return _run(_USERS + "WHERE role = ? ORDER BY username", (role,))

# Files to be uploaded
def _files(sql, args=()):
    rows = _run(_FILES + sql, args)
    for row in rows:
        details = row.pop("upload_details") or ""
        row["doc_hash"] = bytes.fromhex(details[7:]) if details.startswith("sha256=") else b""
        last = row.pop("last_verify") or ""
        row["verify_status"] = last[7:] if last.startswith("status=") else None
        row["opened"] = row["verify_status"] == "verified"
        row["tampered"] = row["verify_status"] in BLOCKED_STATUSES
    return rows

# Storing Encrypted Files that will sent between lawyer and client
def add_file(sender, recipient_id, filename, blob):
    recipient = get_user_by_id(recipient_id)
    with closing(get_connection()) as conn:
        if not recipient or recipient["role"] == sender["role"]:
            log_event(conn, sender["id"], "UPLOAD", False, details=f"bad recipient id={recipient_id}")
            raise PermissionError("Files can only be sent between a lawyer and a client.")

        for field in PACKAGE_FIELDS:
            if not isinstance(blob.get(field), (bytes, bytearray)):
                raise ValueError(f"Package field '{field}' is missing or not bytes.")

        cur = conn.execute(
            "INSERT INTO files (owner_id, recipient_id, filename, ciphertext, encrypted_aes_key, "
            "nonce, tag, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (sender["id"], recipient_id, filename, blob["ciphertext"], blob["aes_encrypted"],
             blob["nonce"], blob["tag"], blob["signature"]),
        )
        conn.commit()
        file_id = cur.lastrowid
        log_event(conn, sender["id"], "UPLOAD", True, file_id=file_id,
                  details=f"sha256={blob['doc_hash'].hex()}")
        return file_id

# Functions to store the shared files
def inbox(user_id):
    return _files("WHERE f.recipient_id = ? ORDER BY f.id DESC", (user_id,))

def sent(user_id):
    return _files("WHERE f.owner_id = ? ORDER BY f.id DESC", (user_id,))

def all_files():
    return _files("ORDER BY f.id DESC")

def get_file(file_id):
    rows = _files("WHERE f.id = ?", (file_id,))
    return rows[0] if rows else None

def write_cipher(file_id, data):
    _run("UPDATE files SET ciphertext = ? WHERE id = ?", (data, file_id))

def replace_crypto(file_id, enc_key, nonce, tag):
    _run("UPDATE files SET encrypted_aes_key = ?, nonce = ?, tag = ? WHERE id = ?",
         (enc_key, nonce, tag, file_id))

# Record Verification for Opened / Tampered
def record_verification(file_id, status):
    with closing(get_connection()) as conn:
        row = conn.execute("SELECT recipient_id FROM files WHERE id = ?", (file_id,)).fetchone()
        if row is None:
            return
        log_event(conn, row["recipient_id"], "VERIFY", status == "verified",
                  file_id=file_id, details=f"status={status}")