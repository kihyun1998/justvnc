# RFB handshake

How a session gets from TCP connect to ServerInit. Client side: `justvnc_proto::client::ClientHandshake`, wrapped by `justvnc_client::ClientSession`. VNC authentication's response: `justvnc_proto::vnc_auth`, shared with the server role and the Proxy.

## Rules taken from the specs

- **Versions.** Only 3.3, 3.7 and 3.8 exist. Anything else a server reports (Apple's 3.889, RealVNC's 4.x/5.x, the miswritten 3.5) is interpreted as 3.3 (RFC 6143 §7.1.1, Appendix A; vnc-rs does the same). The client answers with the server's version when it is 3.7 or 3.8, and with 3.3 otherwise. It never asks for more than the server offered.
- **Security type in 3.3.** The server decides and sends a U32: 0 (refused, followed by a reason), 1 (None) or 2 (VNC authentication). The client sends no security-type byte. Any other value is a protocol violation (`UnexpectedSecurityType`).
- **Security type in 3.7 and 3.8.** The server lists types; the client takes the first one, in the server's order, that it can do. VNC authentication counts only when a password is configured. If VNC authentication was offered and nothing usable was, the error is `PasswordRequired`, not `NoSupportedSecurityType`. A host that can do TLS changes the first rule: "VeNCrypt", below.
- **SecurityResult after None.** In 3.8 the server sends SecurityResult (U32) even for security type None. In 3.3 and 3.7 it does not, and goes straight to ServerInit. Getting this wrong reads the first four bytes of ServerInit as a status and desynchronises silently.
- **Failed authentication.** Only 3.8 follows a failed SecurityResult with a reason. 3.3 and 3.7 send the status and close, so waiting for a reason there waits forever. `SecurityFailed { reason }` is therefore an `Option`.
- **Refusal before security.** A zero security-type count (3.7, 3.8) or a zero security type (3.3) is followed by a U32 reason length and the reason; the server then closes.
- **VNC authentication key.** The password is truncated or zero-padded to 8 bytes (RFC 6143 §7.2.2). Each byte is then bit-reversed, because VNC treats the lowest bit of each byte as DES's first bit. That rule is in rfbproto ("VNC Authentication") and **not** in RFC 6143, so a client built from the RFC alone produces responses every real server rejects. The 16-byte challenge is encrypted as two independent DES blocks (ECB).
- **DES parity.** DES ignores the lowest bit of each key byte. Two keys that differ only there are the same key, so a test that changes only those bits proves nothing.
- **Desktop name encoding.** Unspecified by RFC 6143. rfbproto recommends UTF-8 and requires tolerating invalid UTF-8 without losing sync. `DesktopName` keeps the raw bytes; `to_string_lossy` is for display only.
- **PIXEL_FORMAT.** The max fields are always big-endian, whatever `big-endian-flag` says. The 3 padding bytes are ignored on receive. The flags are booleans as "non-zero": x11vnc sends 0xff for `true-colour-flag`.

## VeNCrypt

Security type 19, taken from rfbproto ("VeNCrypt") and measured against TigerVNC 1.13.1. The state machine is in `ClientHandshake`, the subtypes in `justvnc_proto::vencrypt`.

The server sends its version (two bytes), the client answers 0.2, and the server sends 0 for yes. The server then sends a U8 count and that many U32 subtypes, and the client sends the U32 it takes. For a subtype with TLS the server sends 1 for yes, and TLS starts; for None (1) and VNC authentication (2) in that list it sends no such byte, and the login goes on as it would outside VeNCrypt. Only version 0.2 is spoken.

- **Which logins are taken.** The certificate subtypes: X509None (260), X509Vnc (261) and X509Plain (262), the first in the server's order that the credentials allow. Only where the server lists none of them does the client take None or VNC authentication from the list, unencrypted. Plain (256) sends the password in clear and is never taken. The anonymous TLS subtypes (257 to 259) prove nothing about who the server is and are not supported.
- **When VeNCrypt is taken.** Only by a host that said it can do TLS (`with_tls`), and then wherever the server lists it, ahead of the server's order, because a server may list an unencrypted type first. Without `with_tls` the type is passed over, so a host without TLS sends the bytes it sent before VeNCrypt was known.
- **Missing credentials.** Where the server has a certificate and only the credentials are missing, the handshake fails (`PasswordRequired`, `CredentialsRequired`) instead of taking an unencrypted login. The error is about the first certificate subtype in the list.
- **SecurityResult.** After None in VeNCrypt's list it follows the rule above: sent under 3.8, not under 3.7. After X509None it is sent under 3.7 too. Both were measured on TigerVNC (`tigervnc-3.7-vencrypt-none`, `tigervnc-3.7-vencrypt-x509none`).
- **X509Plain.** U32 user name length, U32 password length, then both. A wrong password gives a SecurityResult of 1 with the reason "Authentication failure: invalid password or username".
- **Bytes before TLS.** After the server's last byte in clear it waits for the client's ClientHello, so anything more is an error (`DataBeforeTls`): read as if it had come inside TLS, bytes put there by somebody on the network would count as the server's.
- **Requiring encryption.** Every login without TLS is chosen in `choose_unencrypted`, in every version and from either list, and that is where `requiring_encryption` refuses.

TigerVNC's default is `TLSVnc,VncAuth`: it lists security types 19 and 2, and subtypes 258 and 2 inside VeNCrypt. With no certificate subtype in there the session is unencrypted, and `Require` fails with `EncryptionUnavailable { offered: [258, 2] }`.

## TLS in the tokio driver

`justvnc_client::tokio::connect_tls` does what `Event::StartTls` asks for, with rustls, behind the feature `tls`.

- **The certificate is judged after the TLS handshake.** rustls checks a certificate in a synchronous call and cannot wait there for a person's answer. The verifier given to it keeps the certificate and checks only that the server holds its key (the handshake signature). The operating system's verdict (`rustls-platform-verifier`) and the caller's answer come next, before the session is told that TLS is up. Until then the session gives out no credential.
- **What counts as untrusted.** Every failure of the operating system's check, one that could not run included: on Linux without CA certificates the verifier cannot be made at all. The caller is then asked. The check blocks, on Windows with revocation lookups over the network, so it runs on Tokio's blocking threads.
- **A trusted certificate is not shown to the caller.** The maintainer decided that only an untrusted one is. A fingerprint the caller stored is therefore not compared where the operating system trusts the certificate for the server's name, and a change from the stored certificate to a trusted one goes unnoticed.
- **A certificate of X.509 version 1 fails with `ConnectError::Tls`**, no credential sent, and the caller is not asked. rustls checks the handshake signature with rustls-webpki, which reads the certificate for it and takes only version 3 (`UnsupportedCertVersion`, `version3` in `src/cert.rs` of 0.103.17). Tried with a version 1 and a version 3 certificate of the same key: the caller was asked about the second only.
- **The reason is escaped.** rustls's text can hold names from the server's certificate as they are, terminal escapes among them.
- **No session resumption.** A resumed TLS session shows no certificate to judge.
- **A close without `close_notify`** reaches the driver as `UnexpectedEof`, and is reported as `Closed`, as on a plain stream.

## Untrusted lengths

`name-length` and `reason-length` are U32s from the peer. Both are checked against `Limits` before the bytes they announce are waited for or allocated, so a peer announcing 4 GB ends the session with `LimitExceeded` instead of growing the receive buffer.

A caller may raise a limit as far as `u32::MAX`. On a 32-bit target (wasm32) the end of such a length does not fit in a `usize`, so offsets are added with `saturating_add`: the end becomes `usize::MAX`, which no buffer reaches, and the handshake waits as it would for any length not yet received. Plain `+` panics there with overflow checks on and wraps without them (`tests/raised_limits.rs`, run on i686 in CI).

## Fixtures

Recorded with `interop/record_handshake.py` and named `<server>-<version>-<case>`. A recording is a pair: `.server.bin` is what the server sent, `.client.bin` what the scripted client sent back. The script computes VNC authentication with pycryptodome's DES, not justvnc's, and the server's SecurityResult in the same recording shows whether that response was accepted. That makes the client bytes an independent expected value.

- `tigervnc-3.8-*`: TigerVNC 1.13.1 (Ubuntu 24.04) from `interop/tigervnc`, `-geometry 1024x768 -depth 24 -desktop justvnc-test`. `none` with no password; `vncauth` with `VNC_PASSWORD=justvnc-secret`, which is longer than 8 bytes; `vncauth-wrong-password` answered with `wrong-pw`.
- `tigervnc-{3.7,3.8}-vencrypt-*`: the same TigerVNC through VeNCrypt, the subtype in the name. `x509*` come from a container with `TLS_USER=justvnc`, `vncauth` from one with `-SecurityTypes TLSVnc,VncAuth` and `none` from one with `-SecurityTypes TLSNone,None`. For `x509*` the `.server.bin` and `.client.bin` pair ends where TLS starts, and `.tls.server.bin` and `.tls.client.bin` are what crossed inside it, decrypted by Python's `ssl`. In the 3.7 ones the server still says 3.8 and the client answers 3.7.
- `x11vnc-*`: x11vnc 0.9.16 (Ubuntu 24.04) on Xvfb 800x600x24, from `interop/x11vnc`, `-desktop justvnc-x11vnc`, version forced with `-rfbversion`. The 3.3 and 3.7 cases outside VeNCrypt come from here, because TigerVNC always offers 3.8. `3.8-vncauth-short-password` uses `abc` to cover zero padding.
- `tightvnc-3.8-loopback-refused`: a Windows TightVNC Server refusing a loopback connection before security. Its reason string comes from TightVNC's `RfbInitializer`.

## Local interop

A TightVNC Server on the developer machine may already own port 5900, and a probe there silently talks to it instead of the container. Publish the containers on other ports (`-p 15900:5900`, `-p 15901:5900`, `-p 15902:5900`) and point `JUSTVNC_TIGERVNC_ADDR`, `JUSTVNC_TIGERVNC_AUTH_ADDR` and `JUSTVNC_TIGERVNC_TLS_ADDR` at them. CI has no such server and uses 5900 to 5902.
