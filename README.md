# LawSecure

**Secure file sharing for law firms.** A desktop app where lawyers and clients exchange confidential documents that are encrypted, signed, and tamper-evident.

LawSecure combines three layers of protection, so a file stays private on the server, can only be opened by its intended recipient, and can be proven to come from the person who sent it:

| Goal | How it is achieved |
|---|---|
| **Confidentiality** | Each file is encrypted with its own random AES-256 key (AES-GCM). That key is then wrapped with the recipient's RSA public key (RSA-OAEP, SHA-256), so only the recipient can unlock it. |
| **Integrity** | AES-GCM's authentication tag rejects any change to the stored ciphertext. |
| **Authenticity** | The sender signs the document with their RSA private key (RSA-PSS, SHA-256). The recipient verifies it with the sender's public key. |

The local SQLite database acting as the server only stores ciphertext, wrapped keys, and public keys. It never stores a plaintext file or an unencrypted private key.

---

## Features

- **Accounts with two roles**, `Lawyer` and `Client`. Files can only travel between a lawyer and a client, never lawyer-to-lawyer or client-to-client.
- **Password-based login** using PBKDF2-HMAC-SHA256 (600,000 iterations) with a random salt for each user.
- **RSA-2048 key pairs** are created at registration for every user. The private key is stored encrypted with the user's password (scrypt + AES-256) and is only held in memory while logged in.
- **Hybrid encryption and digital signatures** for every file sent.
- **Inbox with live status tags**: New, Opened, Verified, Integrity check failed, Signature invalid, Wrong key, Tampered.
- **Automatic re-verification**: files that were opened earlier are re-checked whenever the inbox loads, and blocked if they no longer verify.
- **Audit log** in the database recording registrations, uploads, and verification results.
- **Live security log panel** that explains each cryptographic step as it happens, with a "full detail" window and a text log file.
- **Demo tools** to simulate attacks and watch the app catch them (see [Demo walkthrough](#demo-walkthrough)).

---

## How it works

### Process of Encrypting a file before sending it

```mermaid
flowchart TD
    DOC[/"Document"/]
    SPRIV[("Sender's RSA private key")]
    RPUB[("Recipient's RSA public key")]
    AES["Generate random<br/>256-bit AES key"]

    DOC --> HASH["SHA-256 hash"]
    HASH --> SIGN["Sign with RSA-PSS"]
    SPRIV --> SIGN
    SIGN --> SIG["signature"]

    DOC --> ENC["Encrypt with AES-GCM"]
    AES --> ENC
    ENC --> CT["ciphertext + tag + nonce"]

    AES --> WRAP["Wrap with RSA-OAEP"]
    RPUB --> WRAP
    WRAP --> EK["encrypted AES key"]

    SIG --> DB[("SQLite database")]
    CT --> DB
    EK --> DB
```

### Process of decrypting a file once received

```mermaid
flowchart TD
    DB[("SQLite database")] --> EK["encrypted AES key"]
    DB --> CT["ciphertext + tag + nonce"]
    DB --> SIG["signature"]

    RPRIV[("Recipient's RSA private key<br/>unlocked by password")] --> UNWRAP["Unwrap AES key<br/>RSA-OAEP"]
    EK --> UNWRAP
    UNWRAP -->|"fails"| WK["Wrong key: access denied"]

    UNWRAP --> DEC["Decrypt and check tag<br/>AES-GCM"]
    CT --> DEC
    DEC -->|"tag mismatch"| IF["Integrity check failed: blocked"]

    DEC --> PT["plaintext"]
    PT --> VER["Verify RSA-PSS signature<br/>with sender's public key"]
    SIG --> VER
    VER -->|"invalid"| SI["Signature invalid: blocked"]
    VER -->|"valid"| OK["Verified: Open or Save copy"]
```

The signature is computed over the **plaintext**, so the recipient must decrypt first and then verify.

### Who uses which key

| Action | Key used | Why |
|---|---|---|
| Sign a document | Sender's **private** key | Only the sender can produce a signature their public key verifies. |
| Verify the signature | Sender's **public** key | Anyone can check it, nobody can forge it. |
| Wrap the AES key | Recipient's **public** key | Anyone can lock it for the recipient. |
| Unwrap the AES key | Recipient's **private** key | Only the recipient can unlock it. |

No key pair is used for both signing and encryption.

---

## Getting started

### Requirements

- Python 3.8 or newer (developed on Python 3.11)
- Tkinter (included with the standard Python installers for Windows and macOS)
- [`customtkinter`](https://github.com/TomSchimansky/CustomTkinter) for the interface
- [`pycryptodome`](https://pycryptodome.readthedocs.io/) for the cryptography

### Install

First, get the code using **one** of these two options.

**Option A: clone with Git**

```bash
git clone https://github.com/ivana-queiroz-assis/inse-6110.git
cd LawSecure
```

**Option B: download the ZIP**

1. On the GitHub page, click the green **Code** button, then **Download ZIP**.
2. Extract the ZIP file
3. Open a terminal in the extracted folder (the one containing `LawSecure.py`).

```bash
cd path/to/LawSecure
```

Then install the dependencies:

```bash
pip install -r requirements.txt
```

### Run

```bash
python LawSecure.py
```

On first launch the app creates `lawsecure.db` from `schema.sql` automatically. There is nothing else to configure.

---

## Demo walkthrough

The login screen has three one-click **demo accounts**: `demo_lawyer`, `demo_client`, and `demo_client2`. Clicking one creates the account on first use. The password for all of them is `demo1234`.

1. **Send a file.** Log in as `demo_lawyer`, open **Send file**, pick `demo_client` as the recipient, choose any file, and send. Watch the security log at the bottom show the hash, signature, AES-GCM encryption, and key wrapping.
2. **Receive it.** Log out, log in as `demo_client`, open **Inbox**, and click **Decrypt and open**. The log shows the key unwrap, the GCM tag check, and the signature check. The file is tagged **Verified** and can be opened or saved.
3. **Break it on purpose.** Open **Demo tools**, select the file, and try each attack:

| Demo Tampering Tools | What it does | What the recipient sees |
|---|---|---|
| **Flip a byte in the ciphertext** | Modifies one byte of the stored file. | *Integrity check failed*. The GCM tag no longer matches, so no plaintext is released. |
| **Replace content, keep signature** | Swaps in different encrypted content (validly encrypted for the recipient) but keeps the original signature. | *Signature invalid*. Decryption succeeds, but the signature does not match the new content. |
| **Try to open with my key** | Attempts to open someone else's file with your own private key. Try it as `demo_client2`. | *Wrong key*. The AES key cannot be unwrapped. |

Each tampering tool has a goal of breaking one of the cryptogrphic goals: integrity, authenticity, and confidentiality.

---

## Project structure

```
LawSecure/
├── LawSecure.py        # GUI application (CustomTkinter) and entry point
├── crypto_utils.py     # All cryptography: hashing, keys, AES, RSA, sign/verify, send/receive
├── database.py         # SQLite access layer, validation, and audit logging
├── schema.sql          # Table definitions (users, files, audit_log)
├── requirements.txt    # Python dependencies
├── lawsecure.db        # Created at runtime (SQLite database)
└── lawsecure_log.txt   # Created at runtime (security log of the current session)
```

| File | Responsibility |
|---|---|
| `crypto_utils.py` | `hash_password`, `generate_rsa_keys`, `sign`, `verify`, `encrypt_data_with_AES`, `encryption_AES_key_with_public_RSA`, `send`, `receive`, plus the tampering helpers used by the demo tools. |
| `database.py` | User and file storage, `inbox` / `sent` queries, username and password validation, role enforcement, and `log_event` for the audit trail. |
| `LawSecure.py` | Login and registration, role-based navigation (Send file, Sent files, Inbox, directory, Demo tools), the security log panel, and background threads so the UI stays responsive during key generation. |

### Database schema

| Table | Stores |
|---|---|
| `users` | Username, role, password hash and salt, public key, and the password-encrypted private key. |
| `files` | Sender, recipient, filename, ciphertext, wrapped AES key, nonce, tag, and signature. |
| `audit_log` | Who did what (`REGISTER`, `UPLOAD`, `VERIFY`), on which file, whether it succeeded, and details. |

### Cryptographic primitives

| Goal | Algorithm | Library class |
|---|---|---|
| Password hashing | PBKDF2-HMAC-SHA256, 600,000 iterations | `hashlib.pbkdf2_hmac` |
| Private key protection | scrypt + AES-256-CBC (PKCS#8) | `Crypto.PublicKey.RSA.export_key` |
| Symmetric encryption | AES-GCM, 256-bit key | `Crypto.Cipher.AES` |
| Key wrapping | RSA-OAEP with SHA-256, 2048-bit key | `Crypto.Cipher.PKCS1_OAEP` |
| Digital signature | RSA-PSS with SHA-256 | `Crypto.Signature.pss` |
| Randomness | OS secure random bytes | `Crypto.Random.get_random_bytes` |

---

## Limitations

- **Local server only.** The "server" is a SQLite file on the same machine. There is no network layer, TLS, or real authentication service.
- **Public keys are trusted as stored.** A real deployment would need certificates or another trusted way to distribute public keys so nobody can substitute their own.
- **The security log shows sensitive values.** To make the cryptography visible for teaching, the log displays salts, password hashes, nonces, and signatures, and writes them to `lawsecure_log.txt`. Real systems should never log these.
- **Demo tools are deliberately unsafe.** Any logged-in user can modify any stored file from the Demo tools page. This exists only to demonstrate tamper detection.
- **Decrypted copies touch disk.** "Open" writes a plaintext copy to the system temp folder, and "Save copy" writes it wherever you choose.
- **Demo accounts use a known password** (`demo1234`).
- **No password recovery.** The private key is encrypted with the user's password, so a forgotten password means the account's files cannot be recovered.


## Authors

- Michel Kandalaft
- Alexandre Badji
- Karen Florian Esquivel
- Ivana Queiroz de Assis
- Carine Makougne Tanka  

Concordia University, INSE 6110
