"""Prints the expected bytes in crates/justvnc-client/tests/rsa_aes.rs, computed with pycryptodome.

Usage: python rsa_aes_answers.py

The random numbers of both sides are fixed, and with them the session keys and every encrypted
message but the two hashes, which depend on the RSA keys.
"""
import hashlib
import pathlib
import struct

from Crypto.Cipher import AES

FIXTURE = (pathlib.Path(__file__).parent.parent
           / "crates/justvnc-client/tests/fixtures/tigervnc-3.8-none-retro-update.server.bin")
SERVER_INIT = FIXTURE.read_bytes()[18:54]

CLIENT_RANDOM = bytes(range(0x01, 0x21))
SERVER_RANDOM = bytes(range(0xA0, 0xC0))
PASSWORD = b"justvnc-secret"


def message(key, index, content):
    length = struct.pack(">H", len(content))
    cipher = AES.new(key, AES.MODE_EAX, nonce=index.to_bytes(16, "little"), mac_len=16)
    cipher.update(length)
    encrypted, code = cipher.encrypt_and_digest(content)
    return length + encrypted + code


def show(name, data):
    print(f"{name} ({len(data)} bytes): {data.hex()}")


for bits, digest, size in ((128, hashlib.sha1, 16), (256, hashlib.sha256, 32)):
    client, server = CLIENT_RANDOM[:size], SERVER_RANDOM[:size]
    from_client = digest(server + client).digest()[:size]
    from_server = digest(client + server).digest()[:size]
    show(f"AES-{bits} server 1: asks for a password", message(from_server, 1, b"\x02"))
    show(f"AES-{bits} server 2: SecurityResult", message(from_server, 2, bytes(4)))
    show(f"AES-{bits} server 3: ServerInit", message(from_server, 3, SERVER_INIT))
    show(f"AES-{bits} client 1: credentials",
         message(from_client, 1, bytes([0, len(PASSWORD)]) + PASSWORD))
    show(f"AES-{bits} client 2: ClientInit", message(from_client, 2, b"\x01"))

# A public key that nobody has the private key of: only its fingerprints are looked at.
modulus = bytes([0xC1]) + bytes(range(1, 128))
key = struct.pack(">I", 1024) + modulus + (65537).to_bytes(128, "big")
print("fingerprint:", "-".join(f"{b:02x}" for b in hashlib.sha1(key).digest()[:8]))
show("SHA-256", hashlib.sha256(key).digest())
