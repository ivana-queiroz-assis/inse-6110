-- LawSecure Database
PRAGMA foreign_keys = ON;

-- Users Table
CREATE TABLE IF NOT EXISTS users (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    username              TEXT    NOT NULL UNIQUE,
    role                  TEXT    NOT NULL CHECK (role IN ('lawyer', 'client')),
    password_hash         BLOB    NOT NULL,  
    salt                  BLOB    NOT NULL,  
    public_key            BLOB    NOT NULL, 
    encrypted_private_key BLOB    NOT NULL,
    created_at            TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Files Table
CREATE TABLE IF NOT EXISTS files (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id          INTEGER NOT NULL REFERENCES users(id),
    recipient_id      INTEGER NOT NULL REFERENCES users(id),
    filename          TEXT    NOT NULL,
    ciphertext        BLOB    NOT NULL,
    encrypted_aes_key BLOB    NOT NULL,
    nonce             BLOB    NOT NULL,
    tag               BLOB    NOT NULL,
    signature         BLOB    NOT NULL,
    created_at        TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_files_recipient ON files(recipient_id);
CREATE INDEX IF NOT EXISTS idx_files_owner     ON files(owner_id);

-- Audit Log Table for Download and Uplaod Documents
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER REFERENCES users(id),
    action     TEXT    NOT NULL,
    file_id    INTEGER REFERENCES files(id),
    success    INTEGER NOT NULL CHECK (success IN (0, 1)),
    details    TEXT,
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);