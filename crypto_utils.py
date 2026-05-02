"""
crypto_utils.py — Cryptographic primitives for SecureShare.

Security design:
  • AES-256-CBC (chunk-based, O(1) RAM) for file encryption
  • RSA-2048 / OAEP  to wrap per-file AES session keys per recipient
  • RSA-2048 / PSS + SHA-256 for sender digital signatures
  • PBKDF2-HMAC-SHA256 + AES-256-CBC for private-key envelope encryption
  • SHA-256 for OTP hashing (compare hashes, never plaintext)
"""

import os
import secrets
import hashlib
import logging
import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger(__name__)

CHUNK_SIZE = 65536   # 64 KB — constant memory for files of any size
AES_BLOCK  = 16      # 128-bit block
IV_SIZE    = 16
PBKDF2_ITERATIONS = 390000  # NIST 2023 recommended minimum for HMAC-SHA256


class CryptoUtils:
    # ──────────────────────────────────────────────────────────────────────
    # OTP Utilities
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def generate_otp() -> str:
        """
        Generate a cryptographically secure 6-digit OTP.
        Uses secrets.randbelow (CSPRNG) — never random.random().
        """
        return f"{secrets.randbelow(1_000_000):06d}"

    @staticmethod
    def hash_otp(otp: str) -> str:
        """
        One-way hash an OTP with SHA-256.
        Stored in DB; plaintext OTP is NEVER stored or logged.
        """
        return hashlib.sha256(otp.encode('utf-8')).hexdigest()

    @staticmethod
    def verify_otp(input_otp: str, stored_hash: str) -> bool:
        """Compare hashes using hmac.compare_digest to prevent timing attacks."""
        import hmac
        input_hash = hashlib.sha256(input_otp.encode('utf-8')).hexdigest()
        return hmac.compare_digest(input_hash, stored_hash)

    # ──────────────────────────────────────────────────────────────────────
    # RSA Key Pair Generation
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def generate_key_pair() -> tuple[bytes, bytes]:
        """Generate RSA-2048 key pair. Returns (private_pem, public_pem) bytes."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return private_pem, public_pem

    # ──────────────────────────────────────────────────────────────────────
    # Private Key Envelope Encryption  (PBKDF2 + AES-256-CBC)
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def encrypt_private_key(private_key_pem: bytes, password: str) -> str:
        """
        Encrypt RSA private key PEM with a key derived from *password*.
        Format stored in DB:  base64(salt) : base64(iv) : base64(ciphertext)
        """
        salt = os.urandom(16)
        kdf  = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
            backend=default_backend()
        )
        aes_key = kdf.derive(password.encode('utf-8'))

        iv      = os.urandom(IV_SIZE)
        cipher  = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
        enc     = cipher.encryptor()
        padder  = PKCS7(128).padder()

        padded    = padder.update(private_key_pem) + padder.finalize()
        ciphertext = enc.update(padded) + enc.finalize()

        return (
            base64.b64encode(salt).decode()       + ':' +
            base64.b64encode(iv).decode()         + ':' +
            base64.b64encode(ciphertext).decode()
        )

    @staticmethod
    def decrypt_private_key(encrypted_bundle: str, password: str) -> bytes:
        """Decrypt the private key envelope. Raises ValueError on wrong password."""
        try:
            salt_b64, iv_b64, ct_b64 = encrypted_bundle.split(':')
            salt       = base64.b64decode(salt_b64)
            iv         = base64.b64decode(iv_b64)
            ciphertext = base64.b64decode(ct_b64)

            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=PBKDF2_ITERATIONS,
                backend=default_backend()
            )
            aes_key = kdf.derive(password.encode('utf-8'))

            cipher    = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
            dec       = cipher.decryptor()
            unpadder  = PKCS7(128).unpadder()

            padded    = dec.update(ciphertext) + dec.finalize()
            plaintext = unpadder.update(padded) + unpadder.finalize()
            return plaintext
        except Exception as exc:
            logger.warning("Private key decryption failed: %s", type(exc).__name__)
            raise ValueError("Invalid password or corrupted key data.")

    # ──────────────────────────────────────────────────────────────────────
    # SHA-256 Streaming Hash
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def compute_sha256_stream(file_path: str) -> bytes:
        h = hashlib.sha256()
        with open(file_path, 'rb') as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                h.update(chunk)
        return h.digest()

    # ──────────────────────────────────────────────────────────────────────
    # RSA-PSS Digital Signatures
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def sign_hash(hash_bytes: bytes, private_key_pem: bytes) -> str:
        """Sign a precomputed SHA-256 digest with RSA-PSS. Returns Base64 string."""
        priv = serialization.load_pem_private_key(
            private_key_pem, password=None, backend=default_backend()
        )
        sig = priv.sign(
            hash_bytes,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return base64.b64encode(sig).decode()

    @staticmethod
    def verify_hash_signature(hash_bytes: bytes, signature_b64: str,
                              public_key_pem: str) -> bool:
        """
        Verify an RSA-PSS signature. Returns True only if the signature is valid.
        Any exception (bad sig, wrong key, corrupted data) returns False.
        """
        try:
            pub = serialization.load_pem_public_key(
                public_key_pem.encode(), backend=default_backend()
            )
            sig = base64.b64decode(signature_b64)
            pub.verify(
                sig,
                hash_bytes,
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception as exc:
            logger.warning("Signature verification failed: %s", type(exc).__name__)
            return False

    # ──────────────────────────────────────────────────────────────────────
    # AES-256-CBC Chunked File Encryption / Decryption
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def encrypt_file_chunked(src_path: str, dst_path: str) -> tuple[bytes, bytes, bytes]:
        """
        Stream-encrypt *src_path* → *dst_path* in 64 KB chunks.
        Returns (aes_key, iv, sha256_of_plaintext).
        Memory usage: O(CHUNK_SIZE) regardless of file size.
        """
        aes_key = os.urandom(32)   # AES-256
        iv      = os.urandom(IV_SIZE)
        sha256  = hashlib.sha256()

        cipher    = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        padder    = PKCS7(128).padder()

        with open(src_path, 'rb') as src, open(dst_path, 'wb') as dst:
            while True:
                chunk = src.read(CHUNK_SIZE)
                sha256.update(chunk)
                if not chunk:
                    break
                padded = padder.update(chunk)
                if padded:
                    dst.write(encryptor.update(padded))

            last_padded = padder.finalize()
            if last_padded:
                dst.write(encryptor.update(last_padded))
            dst.write(encryptor.finalize())

        return aes_key, iv, sha256.digest()

    @staticmethod
    def decrypt_file_chunked(src_path: str, dst_path: str,
                             aes_key: bytes, iv: bytes) -> bytes:
        """
        Stream-decrypt *src_path* → *dst_path* in chunks.
        Returns recomputed SHA-256 hash of the recovered plaintext.
        """
        cipher    = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        unpadder  = PKCS7(128).unpadder()
        sha256    = hashlib.sha256()

        with open(src_path, 'rb') as src, open(dst_path, 'wb') as dst:
            while True:
                chunk = src.read(CHUNK_SIZE)
                if not chunk:
                    break
                decrypted = decryptor.update(chunk)
                if decrypted:
                    plain = unpadder.update(decrypted)
                    if plain:
                        dst.write(plain)
                        sha256.update(plain)

            last_dec = decryptor.finalize()
            if last_dec:
                plain = unpadder.update(last_dec)
                if plain:
                    dst.write(plain)
                    sha256.update(plain)

            final = unpadder.finalize()
            if final:
                dst.write(final)
                sha256.update(final)

        return sha256.digest()

    # ──────────────────────────────────────────────────────────────────────
    # RSA Key Wrapping (OAEP) — encrypt/decrypt AES session key
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def encrypt_aes_key(aes_key: bytes, public_key_pem: str) -> bytes:
        pub = serialization.load_pem_public_key(
            public_key_pem.encode(), backend=default_backend()
        )
        return pub.encrypt(
            aes_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    @staticmethod
    def decrypt_aes_key(encrypted_aes_key: bytes, private_key_pem: bytes) -> bytes:
        priv = serialization.load_pem_private_key(
            private_key_pem, password=None, backend=default_backend()
        )
        return priv.decrypt(
            encrypted_aes_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
