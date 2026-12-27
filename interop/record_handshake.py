"""Records both directions of an RFB handshake with a real server, up to ServerInit.

Usage: python record_handshake.py HOST PORT OUT_PREFIX [--version 3.3|3.7|3.8] [--password PW] [--update]
       [--vencrypt SUBTYPE [--username NAME]]

The client side is scripted: it answers with --version (default 3.8), picks the first security
type the server offers that it can do (None, or VNC authentication when --password is given),
answers VNC authentication with pycryptodome's DES, and sends ClientInit with the shared flag
set. With --update it then sends SetEncodings (DesktopSize, CopyRect, Raw) and a full FramebufferUpdateRequest
and reads one FramebufferUpdate of Raw and DesktopSize rectangles. Server bytes go to
OUT_PREFIX.server.bin and client bytes to OUT_PREFIX.client.bin. It stops at the end of ServerInit
(or of the update) or when the server closes.

With --vencrypt it picks VeNCrypt and that subtype: 1, 2, 260 (X509None), 261 (X509Vnc) or 262
(X509Plain). It takes any certificate. What crosses inside TLS goes, decrypted, to
OUT_PREFIX.tls.server.bin and OUT_PREFIX.tls.client.bin.
"""
import argparse
import socket
import ssl
import struct

from Crypto.Cipher import DES

VENCRYPT = 19
X509_NONE, X509_VNC, X509_PLAIN = 260, 261, 262


def vnc_auth_response(password, challenge):
    key = password.encode("latin-1")[:8].ljust(8, b"\0")
    key = bytes(int(f"{b:08b}"[::-1], 2) for b in key)
    return DES.new(key, DES.MODE_ECB).encrypt(challenge)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("out_prefix")
    p.add_argument("--version", default="3.8", choices=["3.3", "3.7", "3.8"])
    p.add_argument("--password")
    p.add_argument("--update", action="store_true")
    p.add_argument("--vencrypt", type=int, choices=[1, 2, X509_NONE, X509_VNC, X509_PLAIN])
    p.add_argument("--username", default="")
    a = p.parse_args()

    sock = socket.create_connection((a.host, a.port), timeout=10)
    server, client = bytearray(), bytearray()
    recorded = {"": (server, client)}

    def start_tls():
        nonlocal sock, server, client
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = context.wrap_socket(sock)
        server, client = bytearray(), bytearray()
        recorded[".tls"] = (server, client)

    def read(n):
        data = b""
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        server.extend(data)
        return data

    def u32():
        return int.from_bytes(read(4), "big")

    def send(data):
        client.extend(data)
        sock.sendall(data)

    try:
        read(12)
        send(f"RFB 003.00{a.version[-1]}\n".encode())
        if a.version == "3.3":
            chosen = u32()
            if chosen == 0:
                read(u32())
                return
        else:
            count = read(1)[0]
            if count == 0:
                read(u32())
                return
            offered = read(count)
            if a.vencrypt is not None:
                usable = [t for t in offered if t == VENCRYPT]
            else:
                usable = [t for t in offered if t == 1 or (t == 2 and a.password is not None)]
            if not usable:
                return
            chosen = usable[0]
            send(bytes([chosen]))
        if chosen == VENCRYPT:
            read(2)
            send(bytes([0, 2]))
            if read(1) != b"\0":
                return
            read(4 * read(1)[0])
            chosen = a.vencrypt
            send(struct.pack(">I", chosen))
            if chosen >= X509_NONE:
                if read(1) != b"\1":
                    return
                start_tls()
        if chosen in (2, X509_VNC):
            send(vnc_auth_response(a.password, read(16)))
        if chosen == X509_PLAIN:
            username, password = a.username.encode(), a.password.encode()
            send(struct.pack(">II", len(username), len(password)) + username + password)
        if chosen != 1 or a.version == "3.8":
            if u32() != 0:
                if a.version == "3.8":
                    read(u32())
                return
        send(bytes([1]))
        header = read(24)
        read(int.from_bytes(header[20:24], "big"))
        if a.update:
            width, height = struct.unpack(">HH", header[:4])
            bytes_per_pixel = header[4] // 8
            send(struct.pack(">BBHiii", 2, 0, 3, -223, 1, 0))
            send(struct.pack(">BBHHHH", 3, 0, 0, 0, width, height))
            _, _, rects = struct.unpack(">BBH", read(4))
            for _ in range(rects):
                _, _, w, h, encoding = struct.unpack(">HHHHi", read(12))
                if encoding == 0:
                    read(w * h * bytes_per_pixel)
    except EOFError:
        pass
    finally:
        sock.close()
        for part, (server, client) in recorded.items():
            for suffix, data in (("server", server), ("client", client)):
                with open(f"{a.out_prefix}{part}.{suffix}.bin", "wb") as f:
                    f.write(data)
            print(f"server {len(server)} bytes, client {len(client)} bytes -> {a.out_prefix}{part}.*.bin")


if __name__ == "__main__":
    main()
