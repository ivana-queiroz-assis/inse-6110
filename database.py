# Database Creation for saving users and relevant information
import os
import sqlite3
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "lawsecure.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('lawyer', 'client')),
    salt BLOB NOT NULL,
    pw_hash BLOB NOT NULL,
    public_key BLOB NOT NULL,
    enc_private_key BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id INTEGER NOT NULL,
    recipient_id INTEGER NOT NULL,
    filename TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    enc_key BLOB NOT NULL,
    nonce BLOB NOT NULL,
    tag BLOB NOT NULL,
    signature BLOB NOT NULL,
    doc_hash BLOB NOT NULL,
    created TEXT NOT NULL,
    opened INTEGER NOT NULL DEFAULT 0
);
"""

def _run(sql, args=()):
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql, args).fetchall()
        conn.commit()
        return rows
    finally:
        conn.close()

def init():
    conn = sqlite3.connect(DB)
    conn.executescript(SCHEMA)
    conn.close()

# Users
def create_user(username, role, salt, pw_hash, public_key, enc_private_key):
    _run("INSERT INTO users (username, role, salt, pw_hash, public_key, enc_private_key) "
         "VALUES (?, ?, ?, ?, ?, ?)", (username, role, salt, pw_hash, public_key, enc_private_key))

def get_user(username):
    rows = _run("SELECT * FROM users WHERE username = ?", (username,))
    return dict(rows[0]) if rows else None

def get_user_by_id(user_id):
    rows = _run("SELECT * FROM users WHERE id = ?", (user_id,))
    return dict(rows[0]) if rows else None

def list_users(role):
    return [dict(r) for r in _run("SELECT * FROM users WHERE role = ? ORDER BY username", (role,))]

def list_all_users():
    return [dict(r) for r in _run("SELECT * FROM users ORDER BY username")]

# Files
_JOIN = ("SELECT f.*, s.username AS sender, r.username AS recipient FROM files f "
         "JOIN users s ON s.id = f.sender_id JOIN users r ON r.id = f.recipient_id ")

def add_file(sender, recipient_id, filename, blob):
    recipient = get_user_by_id(recipient_id)
    if not recipient or recipient["role"] == sender["role"]:
        raise PermissionError("Files can only be sent between a lawyer and a client.")
    _run("INSERT INTO files (sender_id, recipient_id, filename, ciphertext, enc_key, nonce, tag, "
         "signature, doc_hash, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
         (sender["id"], recipient_id, filename, blob["ciphertext"], blob["aes_encrypted"], blob["nonce"],
          blob["tag"], blob["signature"], blob["doc_hash"], datetime.now().strftime("%Y-%m-%d %H:%M")))

def inbox(user_id):
    return [dict(r) for r in _run(_JOIN + "WHERE f.recipient_id = ? ORDER BY f.id DESC", (user_id,))]

def sent(user_id):
    return [dict(r) for r in _run(_JOIN + "WHERE f.sender_id = ? ORDER BY f.id DESC", (user_id,))]

def all_files():
    return [dict(r) for r in _run(_JOIN + "ORDER BY f.id DESC")]

def get_file(file_id):
    rows = _run(_JOIN + "WHERE f.id = ?", (file_id,))
    return dict(rows[0]) if rows else None

def read_cipher(record):
    return record["ciphertext"]

def write_cipher(record, data):
    _run("UPDATE files SET ciphertext = ? WHERE id = ?", (data, record["id"]))

def replace_crypto(file_id, enc_key, nonce, tag):
    _run("UPDATE files SET enc_key = ?, nonce = ?, tag = ? WHERE id = ?", (enc_key, nonce, tag, file_id))

def mark_opened(file_id):
    _run("UPDATE files SET opened = 1 WHERE id = ?", (file_id,))