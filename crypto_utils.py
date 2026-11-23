import hashlib
import os
import secrets

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss

PBKDF2_ITERATIONS = 600_000

FULL_HASH_ON_SCREEN = False

# No Operation Function for Logs
def _noop(tag, msg, level="info", detail=None):
    pass

def short(data, n=8):
    h = data.hex()
    return f"{h[:n]}...{h[-n:]}"

def disp(data):
    return data.hex() if FULL_HASH_ON_SCREEN else short(data)

def fingerprint_full(public_pem):
    return hashlib.sha256(public_pem).hexdigest()

def fingerprint(public_pem):
    return fingerprint_full(public_pem)[:16]


# Authentication
def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return salt, digest

def verify_password(password, salt, expected):
    _, digest = hash_password(password, salt)
    return secrets.compare_digest(digest, expected)

class Lawyer:

    def __init__(self, name):
        self.name = name
        self.rsa_private_key = None
        self.rsa_public_key = None

    def generate_rsa_keys(self, password):
        key = RSA.generate(2048)
        self.rsa_private_key = key
        self.rsa_public_key = key.public_key()
        public_bytes = self.rsa_public_key.export_key(format="PEM")
        private_bytes = self.rsa_private_key.export_key(
            passphrase=password, pkcs=8, protection="scryptAndAES256-CBC")
        return public_bytes, private_bytes

def generate_aes_private_key():
    return get_random_bytes(32)

def load_rsa_private_key(encrypted_pem, password):
    """Replaces the original's `with open(f'{sender.name}_private_file.pem')`
    read: loads a private key from its encrypted bytes instead of a file."""
    return RSA.import_key(encrypted_pem, passphrase=password)

# Sender - Encyrption
def sign(document, sender_private_key, log=_noop):
    doc_hash = SHA256.new(document)
    log("integrity", f"SHA-256 of document: {disp(doc_hash.digest())}",
        detail=f"sha256={doc_hash.hexdigest()}")
    signature = pss.new(sender_private_key).sign(doc_hash)
    log("authenticity", f"RSA-PSS signature created ({len(signature)} bytes): {short(signature)}",
        "ok", detail=f"full signature: {signature.hex()}")
    return signature, doc_hash.digest()

# Verification
def verify(document, signature, sender_public_key, log=_noop):
    doc_hash = SHA256.new(document)
    log("authenticity", f"Recomputed SHA-256 of decrypted file: {disp(doc_hash.digest())}",
        detail=f"sha256={doc_hash.hexdigest()}")
    try:
        pss.new(sender_public_key).verify(doc_hash, signature)
        log("authenticity", "Signature is valid", "ok")
        return True, doc_hash.digest()
    except (ValueError, TypeError):
        log("authenticity", "Signature is invalid", "bad")
        return False, doc_hash.digest()

# Encryption with AES
def encrypt_data_with_AES(aes_symmetric_key, data):
    cipher_aes = AES.new(aes_symmetric_key, AES.MODE_GCM)
    cipher_text, tag = cipher_aes.encrypt_and_digest(data)
    return cipher_text, tag, cipher_aes.nonce

# Decryption with AES ** To be reviewed
def decrypt_data_with_AES(aes_symmetric_key, cipher_text, nonce, tag):
    cipher_aes = AES.new(aes_symmetric_key, AES.MODE_GCM, nonce=nonce)
    return cipher_aes.decrypt_and_verify(cipher_text, tag)

# Encryption with Public Key
def encryption_AES_key_with_public_RSA(rsa_public_key, aes_symmetric_key):
    encryption_rsa = PKCS1_OAEP.new(rsa_public_key, hashAlgo=SHA256)
    return encryption_rsa.encrypt(aes_symmetric_key)

# Decryption with Private Key ** To be reviewed
def decryption_AES_key_with_private_RSA(rsa_private_key, encrypted_aes_key):
    decryption_rsa = PKCS1_OAEP.new(rsa_private_key, hashAlgo=SHA256)
    return decryption_rsa.decrypt(encrypted_aes_key)

# Send Files
def send(sender_private_key, recipient_public_key_pem, document, log=_noop):
    recipient_public_key = RSA.import_key(recipient_public_key_pem)

    signature, doc_hash = sign(document, sender_private_key, log)
    aes_private_key = generate_aes_private_key()
    log("confidentiality", "AES-256 key generated for this file only")
    ciphertext, tag, nonce = encrypt_data_with_AES(aes_private_key, document)
    log("confidentiality", "File encrypted with AES-GCM", "ok",
        detail=f"nonce={nonce.hex()} tag={tag.hex()} ciphertext_bytes={len(ciphertext)}")
    aes_encrypted = encryption_AES_key_with_public_RSA(recipient_public_key, aes_private_key)
    log("confidentiality", "AES key wrapped with recipient's public key (RSA-OAEP)", "ok",
        detail=f"wrapped_key ({len(aes_encrypted)} B)={aes_encrypted.hex()}")
    log("confidentiality", f"Ciphertext preview: {ciphertext[:16].hex()}...",
        detail=f"ciphertext_head={ciphertext[:64].hex()}")

    return {
        "signature": signature,
        "aes_encrypted": aes_encrypted,
        "ciphertext": ciphertext,
        "tag": tag,
        "nonce": nonce,
        "doc_hash": doc_hash,
        "aes_key": aes_private_key,
    }

def send_via_internet(log=_noop):
    log("access", "Recipient received the encrypted document, signature and wrapped AES key", "ok")

# Receive Files
def receive(recipient_private_key, sender_public_key_pem, record, ciphertext, log=_noop):
    sender_public_key = RSA.import_key(sender_public_key_pem)
    details = {"aes_key": None, "recomputed_hash": None}

    try:
        aes_key = decryption_AES_key_with_private_RSA(recipient_private_key, record["enc_key"])
    except (ValueError, TypeError):
        log("confidentiality", "AES key unwrap failed: this file was not encrypted for your private key. Access denied.", "bad")
        return None, "wrong_key", details
    log("confidentiality", "AES key unwrapped with your private key", "ok")
    details["aes_key"] = aes_key

    try:
        plaintext = decrypt_data_with_AES(aes_key, ciphertext, record["nonce"], record["tag"])
    except ValueError:
        log("integrity", "GCM tag mismatch: the stored file was modified. No plaintext released.", "bad",
            detail=f"nonce={record['nonce'].hex()} tag={record['tag'].hex()}")
        return None, "integrity_failed", details
    log("integrity", "GCM tag check passed, file decrypted", "ok",
        detail=f"nonce={record['nonce'].hex()} tag={record['tag'].hex()}")

    log("authenticity", f"Signature ({len(record['signature'])} B): {short(record['signature'])}",
        detail=f"full signature: {record['signature'].hex()}")
    log("authenticity", f"Signer public key fingerprint: {fingerprint(sender_public_key_pem)}",
        detail=f"full fingerprint (SHA-256): {fingerprint_full(sender_public_key_pem)}")
    if record.get("doc_hash"):
        log("authenticity", f"SHA-256 recorded when sent (display only): {disp(record['doc_hash'])}",
            detail=f"sha256={record['doc_hash'].hex()}")

    valid, recomputed_hash = verify(plaintext, record["signature"], sender_public_key, log)
    details["recomputed_hash"] = recomputed_hash
    if not valid:
        return None, "signature_invalid", details
    return plaintext, "verified", details


# Demo Purposes for Tampering with sent files
def flip_byte(data):
    buf = bytearray(data)
    index = len(buf) // 2
    buf[index] ^= 0x01
    return bytes(buf), index

def forge_content(recipient_public_key_pem):
    recipient_public_key = RSA.import_key(recipient_public_key_pem)
    fake = b"This is not the document the lawyer signed."
    aes_key = generate_aes_private_key()
    ciphertext, tag, nonce = encrypt_data_with_AES(aes_key, fake)
    aes_encrypted = encryption_AES_key_with_public_RSA(recipient_public_key, aes_key)
    return {"ciphertext": ciphertext, "aes_encrypted": aes_encrypted, "nonce": nonce, "tag": tag}
