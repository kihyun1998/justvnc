"""Writes starting corpora for the fuzz targets from the recorded fixtures: what servers sent
the client role, and what the recorder sent them.

Usage: python seed_corpus.py   (from fuzz/; writes corpus/<target>/)
"""
import pathlib
import struct

FIXTURES = pathlib.Path(__file__).parent.parent / "crates/justvnc-client/tests/fixtures"
CORPUS = pathlib.Path(__file__).parent / "corpus"
SERVER_INIT = (FIXTURES / "tigervnc-3.8-none-retro-update.server.bin").read_bytes()[18:54]


def extended_cut_text(flags, data=b""):
    return struct.pack(">B3xiI", 3, -4 - len(data), flags) + data


# Extended Clipboard messages the recording lacks: a request and a peek, and the caps of
# libvncserver 0.9.14, which takes no notify and 1 MiB unasked, as they are and with a size the
# host's text is over.
ASKS = extended_cut_text(0x02000001) + extended_cut_text(0x04000000)
LIBVNCSERVER_CAPS = extended_cut_text(0x17000001, struct.pack(">I", 1 << 20))
SMALL_SIZE_CAPS = extended_cut_text(0x17000001, struct.pack(">I", 8))

# What no recording holds: EndOfContinuousUpdates, and a ServerFence with Request and BlockBefore
# set and one byte of payload, as TigerVNC sends them.
CONTINUOUS_UPDATES = b"\x96" + struct.pack(">B3xIB", 248, 0x80000001, 1) + b"\x01"

# Nor this: an update that holds a QEMU Extended Key Event rectangle alone, as QEMU sends it.
TAKES_KEY_POSITIONS = struct.pack(">BxH4Hi", 0, 1, 0, 0, 720, 400, -258)

# Nor this: a 4000x128 screen, and an update of one Tight fill as wide.
WIDE_SCREEN = struct.pack(">HH", 4000, 128)
WIDE_FILL = struct.pack(">BxH4Hi", 0, 1, 0, 0, 4000, 128, 7) + b"\x80\x01\x02\x03"

# Nor this: a server above 3.8. These 3.8 recordings are also written with a Mac's version.
ABOVE_3_8 = ("tigervnc-3.8-none", "tigervnc-3.8-vncauth", "tigervnc-3.8-vncauth-wrong-password",
             "tightvnc-3.8-loopback-refused")

DEFAULT_MAX_CUT_TEXT_LENGTH = 1 << 20
OVERSIZED_CUT_TEXT = struct.pack(">B3xI", 3, DEFAULT_MAX_CUT_TEXT_LENGTH + 1) + b"text"


def write(target, name, data):
    path = CORPUS / target
    path.mkdir(parents=True, exist_ok=True)
    (path / name).write_bytes(data)


def write_vencrypt_handshake(fixture, name):
    """What the server sent before TLS and, where it did TLS, inside it: a pair of fixtures."""
    if name.endswith(".tls"):
        return
    before_tls = fixture.read_bytes()
    if "-3.7-" in name:
        # TigerVNC always says 3.8, and the recording client answered 3.7.
        before_tls = b"RFB 003.007\n" + before_tls[12:]
    inside = fixture.with_name(f"{name}.tls.server.bin")
    rest = inside.read_bytes() if inside.exists() else b""
    credentials = (1 if "none" not in name else 0) | (2 if "x509plain" in name else 0)
    for chunk in (0, 7):
        for encryption in (0, 8):
            write("client_handshake", f"{name}-{chunk}-{encryption}",
                  struct.pack(">BBH", credentials | 4 | encryption, chunk, len(before_tls))
                  + before_tls + rest)


# An RSA-AES server's key message. Any odd number of 1024 bits is taken for a modulus.
RSA_KEY = struct.pack(">I", 1024) + b"\xc1" * 128 + (65537).to_bytes(128, "big")


def write_rsa_aes_handshakes():
    """RSA-AES logins to a server that the target plays from its key on, raw bytes there, and each
    type beside None for a client without a password."""
    refused = b"\0\0\0\1\0\0\0\2no"
    for security_type in (5, 129, 6, 130):
        clear = b"RFB 003.008\n\x02\x02" + bytes([security_type]) + RSA_KEY
        for asks in (1, 2):
            for end, result in (("init", b"\0\0\0\0" + SERVER_INIT), ("refused", refused)):
                contents = bytes([1, asks, len(result)]) + result
                for chunk in (0, 7):
                    for encryption in (0, 8):
                        write("client_handshake",
                              f"rsa-aes-{security_type}-{asks}-{end}-{chunk}-{encryption}",
                              struct.pack(">BBH", 1 | 2 | 16 | 32 | encryption, chunk, len(clear))
                              + clear + contents)
        write("client_handshake", f"rsa-aes-{security_type}-raw",
              struct.pack(">BBH", 1 | 16, 0, len(clear)) + clear + b"\1\0" + b"\x5a" * 400)
        beside_none = b"RFB 003.008\n\x02\x01" + bytes([security_type])
        for name, rest in (("key", RSA_KEY), ("init", b"\0\0\0\0" + SERVER_INIT)):
            write("client_handshake", f"rsa-aes-{security_type}-beside-none-{name}",
                  struct.pack(">BBH", 16, 0, len(beside_none + rest)) + beside_none + rest)


def write_ms_logon_handshakes():
    """MS-Logon II, III and IV, up to ServerInit or a refusal, with server values that give no key,
    and each beside other logins for a client that lacks a credential or may not choose II."""
    refused = b"\0\0\0\1\0\0\0\x17authentication rejected"
    x25519 = bytes(range(1, 33))
    ii = struct.pack(">QQQ", 1103515245, 2147483647, 1719550680)
    for security_type, values, no_key in (
        (113, ii, ii[:8] + bytes(8) + ii[16:]), (118, x25519, bytes(32)), (119, x25519, bytes(32))):
        offer = b"RFB 003.008\n\x01" + bytes([security_type])
        for end, rest in (("init", values + b"\0\0\0\0" + SERVER_INIT), ("refused", values + refused),
                          ("no-key", no_key)):
            for chunk in (0, 7):
                for encryption in (0, 8):
                    write("client_handshake",
                          f"ms-logon-{security_type}-{end}-{chunk}-{encryption}",
                          bytes([1 | 2 | 64 | 128 | encryption, chunk]) + offer + rest)
        beside = b"RFB 003.008\n\x03\x02\x01" + bytes([security_type])
        for credentials in (0, 1, 2, 3):
            for name, server in (("alone", offer), ("beside", beside)):
                write("client_handshake", f"ms-logon-{security_type}-{name}-{credentials}",
                      bytes([credentials | 64, 0]) + server)


def proxy_chunks(target_leg, data):
    header = 0x80 if target_leg else 0
    pieces = [data[i:i + 127] for i in range(0, len(data), 127)]
    return b"".join(bytes([header | len(piece)]) + piece for piece in pieces)


def write_proxy_logins():
    """Encrypted logins of the Proxy to a Target: accepted, refused, with encryption required and
    without a host that can judge. The Viewer's ClientInit and messages come before the Target's
    login or after it, and for RSA-AES the Target's key also before the Viewer's first byte."""
    viewer = (FIXTURES / "tigervnc-3.8-none-copyrect.client.bin").read_bytes()
    judges, accepts, requires, username, plays = 1, 2, 4, 8, 16
    accepted, password = 2, 4

    def write_login(name, login, before, after):
        for suffix, first, last in (("viewer-first", viewer, b""),
                                    ("viewer-last", viewer[:13], viewer[13:])):
            write("proxy_session", f"{name}-{suffix}",
                  bytes([accepted | password, login | username]) + proxy_chunks(False, first)
                  + proxy_chunks(True, before) + after + proxy_chunks(False, last))

    for subtype in ("x509none", "x509vnc", "x509plain"):
        name = f"tigervnc-3.8-vencrypt-{subtype}"
        before = (FIXTURES / f"{name}.server.bin").read_bytes()
        inside = proxy_chunks(True, (FIXTURES / f"{name}.tls.server.bin").read_bytes())
        for suffix, login in (("accepted", judges | accepts), ("refused", judges),
                              ("required", judges | accepts | requires), ("unjudged", 0)):
            write_login(f"{name}-{suffix}", login, before, inside)

    # ServerInit, a bell in a message of its own, and an update of one Raw pixel in two.
    update = struct.pack(">BxH4Hi", 0, 1, 0, 0, 1, 1, 0) + b"\1\2\3\4"
    contents = (b"\1", b"\0\0\0\0" + SERVER_INIT, b"\2", update[:9], update[9:])
    played = b"".join(proxy_chunks(True, content) for content in contents)
    for security_type in (5, 129, 6, 130):
        name = f"rsa-aes-{security_type}"
        before = b"RFB 003.008\n\x02\x02" + bytes([security_type]) + RSA_KEY
        for suffix, login in (("accepted", judges | accepts | plays), ("refused", judges),
                              ("required", judges | accepts | plays | requires)):
            write_login(f"{name}-{suffix}", login, before, played)
        for suffix, login in (("accepted", judges | accepts | plays), ("refused", judges)):
            write("proxy_session", f"{name}-{suffix}-target-first",
                  bytes([accepted | password, login | username]) + proxy_chunks(True, before)
                  + proxy_chunks(False, viewer) + played)
        write_login(f"{name}-raw", judges | accepts, before,
                    proxy_chunks(True, b"\1\0" + b"\x5a" * 400))


def write_viewer_logins():
    """Encrypted logins of a Viewer to the server role and through the Proxy: accepted and rejected,
    and with the Viewer's bytes put before TLS."""
    messages = (FIXTURES / "tigervnc-3.8-none-copyrect.client.bin").read_bytes()[14:]
    target = proxy_chunks(True, (FIXTURES / "tigervnc-3.8-none-copyrect.server.bin").read_bytes())
    v3_7, v3_8, accepts, encrypted = 1, 2, 8, 128
    plays, asks_username = 1, 2
    proxy_accepts, proxy_encrypted, proxy_plays = 2, 32, 64

    for name in ("3.8-vencrypt-x509none", "3.8-vencrypt-x509vnc", "3.8-vencrypt-x509plain",
                 "3.7-vencrypt-x509none"):
        before = (FIXTURES / f"tigervnc-{name}.client.bin").read_bytes()
        inside = (FIXTURES / f"tigervnc-{name}.tls.client.bin").read_bytes()
        version = v3_7 if name.startswith("3.7") else v3_8
        for suffix, decision, size in (("accepted", accepts, len(before)), ("rejected", 0, len(before)),
                                       ("before-tls", accepts, 255)):
            for chunk in (0, 7):
                write("server_session", f"viewer-{name}-{suffix}-{chunk}",
                      bytes([version | decision | encrypted, chunk, size, 0]) + before + inside)
        for suffix, decision in (("accepted", proxy_accepts), ("rejected", 0)):
            write("proxy_session", f"viewer-{name}-{suffix}",
                  bytes([decision | proxy_encrypted, 0]) + proxy_chunks(False, before)
                  + proxy_chunks(False, inside) + target + proxy_chunks(False, messages))

    # The credentials, ClientInit and the recorded messages.
    contents = b"\x05alice\x0ejustvnc-secret", b"\1", messages
    for security_type in (5, 129, 6, 130):
        before = b"RFB 003.008\n" + bytes([security_type])
        for suffix, decision in (("accepted", accepts), ("rejected", 0)):
            for asks in (0, asks_username):
                for chunk in (0, 7):
                    write("server_session",
                          f"viewer-rsa-aes-{security_type}-{suffix}-{asks}-{chunk}",
                          bytes([v3_8 | decision | encrypted, chunk, len(before), plays | asks])
                          + before + b"".join(contents))
        write("server_session", f"viewer-rsa-aes-{security_type}-raw",
              bytes([v3_8 | accepts | encrypted, 0, len(before), 0]) + before + RSA_KEY
              + b"\1\0" + b"\x5a" * 400)
        for suffix, decision in (("accepted", proxy_accepts), ("rejected", 0)):
            write("proxy_session", f"viewer-rsa-aes-{security_type}-{suffix}",
                  bytes([decision | proxy_encrypted | proxy_plays, 0]) + proxy_chunks(False, before)
                  + proxy_chunks(False, contents[0]) + target
                  + b"".join(proxy_chunks(False, content) for content in contents[1:]))

    only_encrypted = b"RFB 003.003\n"
    write("server_session", "viewer-3.3-only-encrypted",
          bytes([v3_8 | accepts | encrypted, 0, len(only_encrypted), 0]) + only_encrypted)


def main():
    for fixture in sorted(FIXTURES.glob("*.server.bin")):
        b = fixture.read_bytes()
        name = fixture.name.removesuffix(".server.bin")
        if "-vencrypt-" in name:
            write_vencrypt_handshake(fixture, name)
            continue
        password = 1 if "vncauth" in name else 0
        for chunk in (0, 7):
            write("client_handshake", f"{name}-{chunk}", bytes([password, chunk]) + b)
            write("client_session", f"{name}-{chunk}", bytes([password, chunk]) + b)
            if name in ABOVE_3_8:
                write("client_handshake", f"{name}-{chunk}-above-3.8",
                      bytes([password, chunk]) + b"RFB 003.889\n" + b[12:])
        # The recordings with messages are RFB 3.8 with one security type, None.
        if b[:12] != b"RFB 003.008\n" or b[12:14] != b"\x01\x01" or len(b) < 18 + 24:
            continue
        init = 18
        end = init + 24 + struct.unpack(">I", b[init + 20:init + 24])[0]
        if end >= len(b):
            continue
        head = b[init + 4:init + 20] + b[init:init + 4]
        for offered in (0, 1, 3, 7, 15):
            write("server_messages", f"{name}-{offered}", head + bytes([offered, 0]) + b[end:])
        write("server_messages", f"{name}-15-update-start", head + bytes([15, 1]) + b[end:])
        if name == "tigervnc-3.8-none-copyrect":
            for suffix, offered, flags, extra in (
                ("continuous", 63, 64, CONTINUOUS_UPDATES),
                ("key-positions", 128, 32, TAKES_KEY_POSITIONS),
            ):
                write("server_messages", f"{name}-{suffix}",
                      head + bytes([offered, 0]) + extra + b[end:] + extra)
                for chunk in (0, 7):
                    write("client_session", f"{name}-{chunk}-{suffix}",
                          bytes([flags, chunk]) + b[:end] + extra + b[end:] + extra)
            write("server_messages", f"{name}-wide-fill",
                  head[:16] + WIDE_SCREEN + bytes([0, 0]) + WIDE_FILL)
            for chunk in (0, 7):
                write("client_session", f"{name}-{chunk}-wide-fill",
                      bytes([0, chunk]) + b[:init] + WIDE_SCREEN + b[init + 4:end] + WIDE_FILL)
        if "cut-text-and-bell" in name:
            write("server_messages", f"{name}-oversized",
                  head + bytes([64, 0]) + b[end:] + OVERSIZED_CUT_TEXT)
            for chunk in (0, 7):
                write("client_session", f"{name}-{chunk}-oversized",
                      bytes([0, chunk]) + b + OVERSIZED_CUT_TEXT)
        if "extended-desktop-size" in name:
            for chunk in (0, 7):
                write("client_session", f"{name}-{chunk}-asks", bytes([32, chunk]) + b)
        if "extended-clipboard" in name:
            for chunk in (0, 7):
                write("client_session", f"{name}-{chunk}-sends", bytes([16, chunk]) + b + ASKS)
                write("client_session", f"{name}-{chunk}-switches",
                      bytes([16 | 128, chunk]) + b + ASKS + b[end:])
                write("client_session", f"{name}-{chunk}-libvncserver",
                      bytes([16, chunk]) + b[:end] + LIBVNCSERVER_CAPS + ASKS)
                write("client_session", f"{name}-{chunk}-small-size",
                      bytes([16, chunk]) + b[:end] + SMALL_SIZE_CAPS + ASKS)

    write_rsa_aes_handshakes()
    write_ms_logon_handshakes()

    for fixture in sorted(FIXTURES.glob("*.client.bin")):
        b = fixture.read_bytes()
        name = fixture.name.removesuffix(".client.bin")
        version = {b"RFB 003.003\n": 0, b"RFB 003.007\n": 1}.get(b[:12], 2)
        flags = version | (4 if "vncauth" in name else 0) | (0 if "wrong" in name else 8)
        for chunk in (0, 7):
            write("server_session", f"{name}-{chunk}", bytes([flags, chunk]) + b)
            write("server_session", f"{name}-{chunk}-damage", bytes([flags | 16, chunk]) + b)
            write("server_session", f"{name}-{chunk}-moves", bytes([flags | 16 | 32 | 64, chunk]) + b)
        # After a 3.8 None handshake (version, security type, ClientInit) come the messages.
        if b[:13] == b"RFB 003.008\n\x01" and len(b) > 14:
            write("client_messages", name, b[14:])

    # The Proxy: a recorded Viewer's handshake and messages, then a recorded Target's bytes.
    for target in ("tigervnc-3.8-none-copyrect", "tigervnc-3.8-vncauth", "tigervnc-3.8-none-tight-jpeg"):
        server = (FIXTURES / f"{target}.server.bin").read_bytes()
        viewer = (FIXTURES / f"{target}.client.bin").read_bytes()
        flags = 2 | (4 if "vncauth" in target else 0)
        chunks = proxy_chunks(False, viewer) + proxy_chunks(True, server)
        write("proxy_session", target, bytes([flags, 0]) + chunks)
        write("proxy_session", f"{target}-tap", bytes([flags | 16, 0]) + chunks)
    # A Viewer that sends more than the 64 KiB kept for it before the Target has answered.
    write("proxy_session", "viewer-flood",
          bytes([2, 0]) + proxy_chunks(False, b"RFB 003.008\n\x01" + bytes(65537 + 127)))
    write_proxy_logins()
    write_viewer_logins()

    write("record_replay", "tigervnc-copyrect", recording_from(
        (FIXTURES / "tigervnc-3.8-none-copyrect.server.bin").read_bytes()))


def recording_from(server):
    """A Recording of a 3.8 None session whose updates hold Raw (32 bpp) and CopyRect only, one
    entry per message as the Proxy writes them, after the Viewer's SetEncodings and request."""
    init_start = 18
    init_end = init_start + 24 + struct.unpack(">I", server[init_start + 20:init_start + 24])[0]
    init = server[init_start:init_end]
    width, height = struct.unpack(">HH", init[:4])
    out = bytearray(b"JUSTVNC-RECORDING" + struct.pack(">HI", 1, len(init)) + init)
    time = 0

    def entry(direction, data):
        nonlocal time
        time += 1000
        out.extend(struct.pack(">BQI", direction, time, len(data)) + data)

    entry(1, struct.pack(">BBH2i", 2, 0, 2, 1, 0))
    entry(1, struct.pack(">BBHHHH", 3, 0, 0, 0, width, height))
    at = init_end
    while at < len(server):
        count = struct.unpack(">H", server[at + 2:at + 4])[0]
        header, at = server[at:at + 4], at + 4
        for n in range(count):
            w, h, enc = struct.unpack(">HHi", server[at + 4:at + 12])
            size = 12 + (w * h * 4 if enc == 0 else 4)
            entry(0, (header if n == 0 else b"") + server[at:at + size])
            at += size
    return bytes(out)


if __name__ == "__main__":
    main()
