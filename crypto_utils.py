"""
crypto_utils.py - cryptographic building blocks for the CSE722 encrypted chat.

Primitives (all from the `cryptography` library, https://cryptography.io):
  * RSA-2048 long-term identity key pair      (signing + key transport)
  * SHA-256 fingerprint of the public key      (out-of-band verification)
  * RSA-OAEP (SHA-256)                         (confidentiality of the AES key)
  * RSA-PSS  (SHA-256)                         (authenticity + integrity)
  * AES-256-GCM                                (encrypted chat messages)
"""

import hashlib
import os
import struct

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = [
    "InvalidSignature", "InvalidTag",
    "load_or_create_identity", "public_key_to_pem", "public_key_from_pem",
    "fingerprint", "rsa_encrypt", "rsa_decrypt", "sign", "verify",
    "new_aes_key", "aes_encrypt", "aes_decrypt", "keyx_signed_data",
]

RSA_BITS = 2048
AES_KEY_BYTES = 32      # AES-256
GCM_NONCE_BYTES = 12    # 96-bit nonce recommended for GCM


# --------------------------------------------------------------------------
# Identity key pair (step ii)
# --------------------------------------------------------------------------
def load_or_create_identity(key_dir):
    """Load the RSA identity key from key_dir, or generate it on first launch.

    Returns (private_key, created) where created is True on first launch.
    """
    os.makedirs(key_dir, exist_ok=True)
    priv_path = os.path.join(key_dir, "identity_private.pem")
    pub_path = os.path.join(key_dir, "identity_public.pem")

    if os.path.exists(priv_path):
        with open(priv_path, "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)
        return private_key, False

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    with open(pub_path, "wb") as f:
        f.write(public_key_to_pem(private_key.public_key()))
    return private_key, True


def public_key_to_pem(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_from_pem(pem_bytes):
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < RSA_BITS:
        raise ValueError("peer key is not an RSA-2048+ public key")
    return key


def fingerprint(public_key):
    """SHA-256 over the DER-encoded public key, shown as groups of 4 hex chars."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    h = hashlib.sha256(der).hexdigest().upper()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


# --------------------------------------------------------------------------
# RSA-OAEP (confidentiality) and RSA-PSS (authenticity / integrity)
# --------------------------------------------------------------------------
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def rsa_encrypt(public_key, data):
    return public_key.encrypt(data, _OAEP)


def rsa_decrypt(private_key, data):
    return private_key.decrypt(data, _OAEP)


def sign(private_key, data):
    return private_key.sign(data, _PSS, hashes.SHA256())


def verify(public_key, signature, data):
    """Raises InvalidSignature if the signature does not match."""
    public_key.verify(signature, data, _PSS, hashes.SHA256())


def keyx_signed_data(sender_fp, receiver_fp, nonce, timestamp, enc_key):
    """Canonical byte string that the key-exchange signature covers.

    Binding the sender and receiver fingerprints stops the signed blob from
    being replayed to a different recipient; nonce + timestamp stop replays.
    """
    return b"|".join([
        b"CSE722-KEYX-v1",
        sender_fp.encode(),
        receiver_fp.encode(),
        nonce,
        struct.pack(">Q", timestamp),
        enc_key,
    ])


# --------------------------------------------------------------------------
# AES-256-GCM (confidentiality + integrity of chat messages)
# --------------------------------------------------------------------------
def new_aes_key():
    return AESGCM.generate_key(bit_length=AES_KEY_BYTES * 8)


def aes_encrypt(key, plaintext, aad):
    """Returns (nonce, ciphertext||tag). A fresh random nonce per message."""
    nonce = os.urandom(GCM_NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_decrypt(key, nonce, ciphertext, aad):
    """Raises InvalidTag if the ciphertext, nonce or AAD was modified."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
