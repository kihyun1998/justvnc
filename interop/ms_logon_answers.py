"""Prints the expected bytes in crates/justvnc-client/tests/ms_logon.rs, computed with pycryptodome,
cryptography and hashlib.

Usage: python ms_logon_answers.py

The random numbers are fixed: the private key and what fills up each field are the bytes 1, 2, 3 and
so on, each from 1. With them and the server's values fixed, every byte the client sends is.
"""
import hashlib

from Crypto.Cipher import DES, ChaCha20_Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

USERNAME = "EXAMPLE\\jürgen".encode()
PASSWORD = b"justvnc-secret"
SERVER_PRIVATE = bytes(range(0xA0, 0xC0))


def random(length):
    return bytes(i % 256 for i in range(1, length + 1))


def randomly_filled(text, length):
    return text + b"\0" + random(length - len(text) - 1)


def reversed_bits(data):
    return bytes(int(f"{b:08b}"[::-1], 2) for b in data)


def des_cbc(secret, field):
    return DES.new(reversed_bits(secret), DES.MODE_CBC, iv=secret).encrypt(field)


def fields_in_des(secret):
    return (des_cbc(secret, randomly_filled(USERNAME, 256))
            + des_cbc(secret, randomly_filled(PASSWORD, 64)))


def show(name, data):
    print(f"{name} ({len(data)} bytes): {data.hex()}")


# UltraVNC's own numbers stay below 2**31. The second pair needs all 64 bits.
for name, generator, modulus, server_private in (
    ("II", 1103515245, 2147483647, 123456789),
    ("II, 64 bits", 0xFEDCBA9876543210, 2**64 - 59, 0xF0E1D2C3B4A59687),
):
    private = int.from_bytes(random(8), "big")
    server_public = pow(generator, server_private, modulus)
    secret = pow(server_public, private, modulus).to_bytes(8, "big")
    show(f"{name}: server",
         b"".join(n.to_bytes(8, "big") for n in (generator, modulus, server_public)))
    show(f"{name}: client",
         pow(generator, private, modulus).to_bytes(8, "big") + fields_in_des(secret))

server_key = X25519PrivateKey.from_private_bytes(SERVER_PRIVATE)
client_key = X25519PrivateKey.from_private_bytes(random(32))
server_public = server_key.public_key().public_bytes_raw()
client_public = client_key.public_key().public_bytes_raw()
shared = client_key.exchange(X25519PublicKey.from_public_bytes(server_public))
show("III and IV: server", server_public)

show("III: client", client_public + fields_in_des(hashlib.sha256(shared).digest()[:8]))


def derived(text, length):
    return hashlib.blake2b(text, key=shared, digest_size=length).digest()


def sealed(nonce_text, text, length):
    cipher = ChaCha20_Poly1305.new(key=derived(b"uvnc-mslogon4-key", 32),
                                   nonce=derived(nonce_text, 24))
    encrypted, tag = cipher.encrypt_and_digest(text.ljust(length, b"\0"))
    return encrypted + tag


show("IV: client", client_public + sealed(b"uvnc-mslogon4-user", USERNAME, 256)
     + sealed(b"uvnc-mslogon4-passwd", PASSWORD, 64))
