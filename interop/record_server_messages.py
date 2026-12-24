"""Records what a VNC server sends between updates while X commands run inside its container.

Usage: python record_server_messages.py HOST PORT OUT_PREFIX --exec "podman exec NAME" CMD [CMD ...]

The client side is scripted: an RFB 3.8 handshake with security type None, ClientInit with the
shared flag set, then SetEncodings (Raw) and nothing else, so the server sends no updates. Each
CMD then runs in the container with DISPLAY=:0, and whatever the server sends within a second of
it is kept. Server bytes go to OUT_PREFIX.server.bin and client bytes to OUT_PREFIX.client.bin.

With --extended-clipboard, SetEncodings holds Extended Clipboard too, and the client answers the
server's caps with its own and each notify that lists text with a request.
"""
import argparse
import shlex
import socket
import struct
import subprocess
import time

EXTENDED_CLIPBOARD = -1063131698
TEXT, CAPS, REQUEST, NOTIFY = 1, 1 << 24, 1 << 25, 1 << 27
ACTIONS = 0x1F << 24


def answers(messages):
    """The client's answers to the whole messages at the start of `messages`, and their length."""
    out, at = b"", 0
    while at < len(messages):
        if messages[at] == 2:  # Bell
            at += 1
            continue
        assert messages[at] == 3, f"message type {messages[at]} is not expected"
        if len(messages) < at + 8:
            break
        length = struct.unpack(">i", messages[at + 4:at + 8])[0]
        if len(messages) < at + 8 + abs(length):
            break
        if length < 0:
            flags = struct.unpack(">I", messages[at + 8:at + 12])[0]
            if flags & CAPS:
                out += struct.pack(">B3xiII", 6, -8, TEXT | ACTIONS, 0)
            elif flags & NOTIFY and flags & TEXT:
                out += struct.pack(">B3xiI", 6, -4, TEXT | REQUEST)
        at += 8 + abs(length)
    return out, at


def main():
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("out_prefix")
    p.add_argument("--exec", required=True, dest="exec_prefix")
    p.add_argument("--extended-clipboard", action="store_true")
    p.add_argument("commands", nargs="+")
    a = p.parse_args()

    sock = socket.create_connection((a.host, a.port), timeout=10)
    server, client = bytearray(), bytearray()

    def read(n):
        data = b""
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        server.extend(data)
        return data

    def send(data):
        client.extend(data)
        sock.sendall(data)

    read(12)
    send(b"RFB 003.008\n")
    read(read(1)[0])
    send(b"\x01")
    assert read(4) == b"\0\0\0\0", "security failed"
    send(b"\x01")
    header = read(24)
    read(int.from_bytes(header[20:24], "big"))
    encodings = [EXTENDED_CLIPBOARD, 0] if a.extended_clipboard else [0]
    send(struct.pack(f">BBH{len(encodings)}i", 2, 0, len(encodings), *encodings))
    answered = len(server)

    sock.settimeout(1.0)
    for command in ["true"] * a.extended_clipboard + a.commands:
        subprocess.run(shlex.split(a.exec_prefix) + ["sh", "-c", f"export DISPLAY=:0; {command}"], check=True)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            server.extend(chunk)
            if a.extended_clipboard:
                reply, used = answers(server[answered:])
                answered += used
                if reply:
                    send(reply)
    sock.close()
    for suffix, data in (("server", server), ("client", client)):
        with open(f"{a.out_prefix}.{suffix}.bin", "wb") as f:
            f.write(data)
    print(f"server {len(server)} bytes, client {len(client)} bytes -> {a.out_prefix}.*.bin")


if __name__ == "__main__":
    main()
