# INSE 6110 – Part 04: Hybrid Encryption and Digital Signature

A Python demo of how one lawyer (**Ivana, the sender**) securely prepares a PDF for another lawyer (**Karen, the receiver**). The script protects the document with three layers:

1. **Confidentiality**: the PDF is encrypted with a fresh random AES-256 key using AES-GCM.
2. **Key protection**: that AES key is encrypted with **Karen's RSA public key** (RSA-OAEP), so only Karen can recover it.
3. **Authenticity and integrity**: the PDF is signed with **Ivana's RSA private key** (RSA-PSS with SHA-256), so Karen can verify who sent it and that it was not altered.

The result is bundled into a single package (a Python dictionary) and "sent" by a function that only prints a message, since no network is involved.

This script covers the **sender side**. The receiver-side steps (decrypting the AES key, decrypting the PDF, and calling `verify()`) are not part of this file.

---

## How it works

```mermaid
flowchart TD
    PDF[/"inse-6110-project.pdf"/]
    IK[("Ivana's RSA key pair")]
    KK[("Karen's RSA key pair")]
    AES["generate_aes_private_key()<br/>random 256-bit AES key"]

    PDF --> SIGN["sign()<br/>RSA-PSS + SHA-256<br/>(Ivana's private key)"]
    IK --> SIGN
    SIGN --> SIG["signature"]

    PDF --> ENC["encrypt_data_with_AES()<br/>AES-GCM"]
    AES --> ENC
    ENC --> CT["ciphertext + tag + nonce"]

    AES --> WRAP["encryption_AES_key_with_public_RSA()<br/>RSA-OAEP + SHA-256<br/>(Karen's public key)"]
    KK --> WRAP
    WRAP --> EK["encrypted AES key"]

    SIG --> PKG["package (dict)"]
    CT --> PKG
    EK --> PKG
    PKG --> NET["send_via_internet()<br/>(simulated)"]
```

### Step by step

1. `main` reads the PDF and creates the two `Lawyer` objects. Each lawyer generates **their own** RSA-2048 key pair, saved as PEM files.
2. `send()` then does the following:
   1. The **sender** generates a fresh 256-bit AES key. The receiver never holds the plaintext key.
   2. The PDF is signed with the sender's private key (RSA-PSS, SHA-256).
   3. The AES key is encrypted with the receiver's public key (RSA-OAEP, SHA-256).
   4. The PDF is encrypted with the AES key (AES-GCM), producing the ciphertext, the authentication tag, and the nonce.
   5. Everything is collected into one package and "sent".

### Who uses which key

| Action | Key used | Why |
|---|---|---|
| Sign the document | Ivana's **private** key | Only Ivana can produce a signature that her public key verifies. |
| Verify the signature | Ivana's **public** key | Anyone can check it, nobody can forge it. |
| Encrypt the AES key | Karen's **public** key | Anyone can lock it for Karen. |
| Decrypt the AES key | Karen's **private** key | Only Karen can unlock it. |

No key pair is used for both signing and encryption, and neither lawyer ever has the other's private key.

---

## The package

`send()` returns a dictionary with five entries, all of type `bytes`:

| Field | Content | Size |
|---|---|---|
| `signature` | RSA-PSS signature of the PDF | 256 bytes (RSA-2048) |
| `aes_encrypted` | The AES key, encrypted with Karen's public key | 256 bytes |
| `ciphertext` | The PDF, encrypted with AES-GCM | Same size as the PDF |
| `tag` | GCM authentication tag | 16 bytes |
| `nonce` | GCM nonce | 16 bytes |

The receiver needs the nonce and the tag together with the ciphertext to decrypt and authenticate. They are not secret. Only the AES key is.

---

## Code overview

| Function / class | Purpose |
|---|---|
| `Lawyer` | A participant with a name and their own RSA key pair (`rsa_private_key`, `rsa_public_key`). |
| `Lawyer.generate_rsa_keys()` | Generates an RSA-2048 pair and saves `<name>_public_key_file.pem` and `<name>_private_file.pem`. |
| `generate_aes_private_key()` | Returns 32 random bytes to use as the AES-256 key. |
| `sign(document, sender)` | Loads the sender's private key from its PEM file, signs the document with RSA-PSS + SHA-256, writes `signature_file`, and returns the signature bytes. |
| `verify(document, signature, sender_public_key)` | Prints whether a signature is valid. It is defined here for the receiver side and is not called by `main`. |
| `encrypt_data_with_AES(key, data)` | Encrypts with AES-GCM and returns `(ciphertext, tag, nonce)`. |
| `encryption_AES_key_with_public_RSA(public_key, aes_key)` | Encrypts the AES key with RSA-OAEP (SHA-256). |
| `send(sender, receiver, document)` | Runs the whole sender-side pipeline and returns the package. |
| `send_via_internet(...)` | Placeholder that simulates delivery by printing a message. |
| `read_file()` | Reads `inse-6110-project.pdf` as bytes. |

---

## Requirements

- Python 3.8+
- [PyCryptodome](https://pycryptodome.readthedocs.io/)

```bash
pip install pycryptodome
```

> Install `pycryptodome`, not `pycrypto`. Both use the `Crypto` import name, but `pycrypto` is unmaintained and does not provide `Crypto.Signature.pss`.

## Usage

1. Put the PDF in the same folder as the script and name it `inse-6110-project.pdf` (or change `DOCUMENT_PATH` at the top of the script).
2. Run:

```bash
python part-04-encryption.py
```

### Files created

| File | Contents |
|---|---|
| `Ivana_public_key_file.pem` / `Ivana_private_file.pem` | Sender's RSA key pair |
| `Karen_public_key_file.pem` / `Karen_private_file.pem` | Receiver's RSA key pair |
| `signature_file` | The signature of the PDF |

The `*_private_file.pem` files are secret. Do not commit them to version control.

### Example output

```
Lawyer received the document encrypted, signature and the aes symmetric key!
{'signature': b'...', 'aes_encrypted': b'...', 'ciphertext': b'...', 'tag': b'...', 'nonce': b'...'}
```

The second line is the full package printed as raw bytes, so its length grows with the size of the PDF.

---

## Cryptographic primitives

| Goal | Algorithm | Library class |
|---|---|---|
| Symmetric encryption | AES-GCM, 256-bit key | `Crypto.Cipher.AES` |
| Key encryption | RSA-OAEP with SHA-256, 2048-bit key | `Crypto.Cipher.PKCS1_OAEP` |
| Digital signature | RSA-PSS with SHA-256 | `Crypto.Signature.pss` |
| Hashing | SHA-256 | `Crypto.Hash.SHA256` |
| Randomness | OS-provided secure random bytes | `Crypto.Random.get_random_bytes` |

---

## Limitations

This is a classroom demo, not production code:

- **Sender side only.** The script does not decrypt the AES key, decrypt the PDF, or call `verify()`. The signature is computed over the plaintext PDF, so the receiver must decrypt first and then verify.
- **New keys on every run.** The RSA pairs are regenerated and the PEM files overwritten each time, so signatures and packages from an earlier run cannot be verified or decrypted with the new keys.
- **`sign()` reads the private key from disk.** `generate_rsa_keys()` must run before `send()`.
- **Private keys are stored unencrypted.** For real use, protect them with a passphrase: `export_key(passphrase=..., pkcs=8, protection=...)`.
- **Public keys are shared in-process.** A real system needs a trusted way to distribute them (for example certificates) so nobody can substitute their own.
- **The package is an in-memory dictionary.** A real system would serialize it (for example JSON with base64 values) and send it over a network.

---

## Author

Ivana Assis – Concordia University, INSE 6110
