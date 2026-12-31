# RFB handshake

How a session gets from TCP connect to ServerInit, from the client's side: `justvnc_proto::client::ClientHandshake`, wrapped by `justvnc_client::ClientSession`. The server's side of the same logins is in `serving-a-viewer.md`. VNC authentication's response: `justvnc_proto::vnc_auth`, shared with the server role and the Proxy.

## Rules taken from the specs

- **Versions.** Only 3.3, 3.7 and 3.8 exist. The client answers 3.7 with 3.7, 3.8 and everything above it (Apple's 3.889, Intel AMT's 4.0, RealVNC's 4.1 and 5.0) with 3.8, and everything else (3.3, the miswritten 3.5) with 3.3, and then follows the rules of the version it answered. It never asks for more than the server offered.
- **Above 3.8 the client departs from RFC 6143 (maintainer's call, #55).** Section 7.1.1 says that other version numbers "should be interpreted as 3.3 since they do not implement the different handshake in 3.7 or 3.8". A Mac does implement it: after `RFB 003.003` macOS 27, with no VNC password allowed, refused with "Incompatible Version.", and after `RFB 003.008` it sent a list of security types ([r-shell#428](https://github.com/GOODBOY008/r-shell/issues/428)). justvnc itself has not been tried against a Mac. Other clients, read in their source on 2026-12-31: TigerVNC and gtk-vnc answer every version above 3.8 with 3.8; libvncclient does too, but takes 3.14 and 3.16 as 3.4 and 3.6; noVNC does for 3.889, 4.0, 4.1 and 5.0 and fails on a version it does not list; vnc-rs answers 3.889 with 3.8 only where its host set up the Apple account login, and every other version it does not know with 3.3.
- **Security type in 3.3.** The server decides and sends a U32: 0 (refused, followed by a reason), 1 (None) or 2 (VNC authentication). The client sends no security-type byte. Any other value is a protocol violation (`UnexpectedSecurityType`).
- **Security type in 3.7 and 3.8.** The server lists types; the client takes the first one, in the server's order, that it can do. VNC authentication counts only when a password is configured. If VNC authentication was offered and nothing usable was, the error is `PasswordRequired`, not `NoSupportedSecurityType`. A host that can do TLS or judge a server's key changes the first rule, and so does MS-Logon: "VeNCrypt", "RSA-AES" and "MS-Logon", below.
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
- **When VeNCrypt is taken.** Only by a host that said it can do TLS (`with_tls`), and then wherever the server lists it, ahead of the unencrypted types, because a server may list one of those first. Where RSA-AES can be taken too, "Order of preference" below says which goes first. Without `with_tls` the type is passed over, so a host without TLS sends the bytes it sent before VeNCrypt was known.
- **Missing credentials.** Where the server has a certificate and only the credentials are missing, the handshake fails (`PasswordRequired`, `CredentialsRequired`) instead of taking an unencrypted login. The error is about the first certificate subtype in the list.
- **SecurityResult.** After None in VeNCrypt's list it follows the rule above: sent under 3.8, not under 3.7. After X509None it is sent under 3.7 too. Both were measured on TigerVNC (`tigervnc-3.7-vencrypt-none`, `tigervnc-3.7-vencrypt-x509none`).
- **X509Plain.** U32 user name length, U32 password length, then both. A wrong password gives a SecurityResult of 1 with the reason "Authentication failure: invalid password or username".
- **Bytes before TLS.** After the server's last byte in clear it waits for the client's ClientHello, so anything more is an error (`DataBeforeTls`): read as if it had come inside TLS, bytes put there by somebody on the network would count as the server's.
- **Requiring encryption.** Every login without TLS or RSA-AES is chosen in `choose_unencrypted`, in every version and from either list, and that is where `requiring_encryption` refuses. RSA-AES that leaves the session unencrypted (6 and 130) and MS-Logon are passed over before that.

TigerVNC's default is `TLSVnc,VncAuth`: it lists security types 19 and 2, and subtypes 258 and 2 inside VeNCrypt. With no certificate subtype in there the session is unencrypted, and `Require` fails with `EncryptionUnavailable { offered: [258, 2] }`.

## RSA-AES

Security types 5 (RA2), 129 (RA2_256), 6 (RA2ne) and 130 (RA2ne_256), behind the feature `rsa-aes`, taken from rfbproto ("RSA-AES Security Type") and measured against TigerVNC 1.13.1. The login is in `justvnc_proto::client` (`client/rsa_aes.rs`) and `justvnc_proto::server` (`server/rsa_aes.rs`), what both compute in `rsa_aes.rs`, and the encrypted messages in `justvnc_proto::Channel`, which `ClientSession`, `ServerSession`, and `ProxySession` on both legs, put between the wire and the handshake or message reader. All of it is sans-IO, so a host wraps no stream.

The server sends its RSA key. The client answers with its own key and a random number encrypted to the server's, and the server with a random number encrypted to the client's. Both derive one AES key for each direction. From then on every message is a U16 length, the content in AES-EAX, and a 16-byte code. Each side sends a hash over both RSA keys, the server says which credentials it wants, and the client sends them. For 6 and 130 encryption ends there, in both directions, before the SecurityResult.

- **When it is taken.** Only by a host that said it can judge a server's key (`with_server_keys`; `Host::server_keys` in the client role, `TargetLogin::server_keys` in the Proxy). Without the feature or without that, the client sends the bytes it sent before RSA-AES was known.
- **Order of preference (maintainer's call, #25).** 129, 5, then VeNCrypt where the host can do TLS, then 130, 6, then the unencrypted types, whatever the server's order. Where MS-Logon goes among the last is under "MS-Logon". The maintainer was shown what it costs: a server with a certificate the operating system trusts now has its key put to the caller, and RSA-AES has no forward secrecy. The other order costs more: VeNCrypt's list may hold no certificate subtype, which is seen only once VeNCrypt is chosen, and the login is then unencrypted, or fails where encryption is required.
- **Without a password, 130 and 6 are passed over where the same list holds None (maintainer's call, #25).** They always ask for a password, so the login would fail, and there is no session encryption to lose. 129 and 5 are still taken: failing there keeps a session from losing its encryption silently.
- **6 and 130 leave the session unencrypted.** `is_encrypted` stays `false`, and `requiring_encryption` passes them over before anything is sent. They still go before VNC authentication, because they keep the password from the network.
- **The random numbers** are 16 bytes for 5 and 6 and 32 bytes for 129 and 130. rfbproto does not say the latter; with 16 bytes TigerVNC closed the connection.
- **The server's key is judged before the client sends anything but the security type.** Bytes that arrive before the answer are an error (`DataBeforeClientKey`): a server has nothing to say before it has the client's key.
- **Key sizes.** 1024 to 8192 bits, as TigerVNC takes. The size is checked before the bytes it announces are waited for. A modulus shorter than its announced size is refused, since the fields after it are sized by the announcement.
- **The fingerprint** is the first 8 bytes of a SHA-1 over the key message (length, modulus, exponent), in the form TigerVNC shows. The SHA-256 over the same bytes is for storing.
- **The server's hash is checked before the credentials are sent.** A mismatch (`ServerHashMismatch`) means the server saw other keys than the client did.
- **Credentials.** The server asks for a password (2) or a user name and a password (1). The answer is the user name, empty where it is not asked for, and the password, each after a U8 length. A missing one, or one over the 255 bytes its length can say, is an error of its own and nothing is sent. Where RSA-AES is chosen without a password set, the login fails once the server asks.
- **TigerVNC compares the password with the 8 bytes `vncpasswd` stored.** With `-RequireUsername=0` and a longer password in `vncpasswd`, logging in with the whole password fails with "Authentication failure" and with its first 8 bytes succeeds, for all four types. In VNC authentication both sides cut it, so the whole one works there. The client sends what it was given, as TigerVNC's own viewer does.
- **TigerVNC refuses an address** after 5 connections in a row that did not log in ("Too many security failures"). One the client closed before it chose a security type counts too. The interop container with an RSA key raises `BlacklistThreshold`.
- **A changed message** fails its code: `AlteredMessage`, in the login and after it. The length is covered by the code but has to be believed until the whole message is there. During the login the client therefore takes no message longer than the one it waits for, so a length that grew fails at once. After the login it waits for up to 65535 bytes.
- **Messages are decrypted one at a time**, so that a reply to an earlier message is sent whether or not a later one, already received, was changed.
- **A message we send** holds at most 2048 bytes, whichever side we are (maintainer's call, #25, for the servers named here). A message boundary means nothing to RFB in either direction, so the cost is 18 bytes a message. TigerVNC keeps to 8192, but neatvnc, the library wayvnc uses, takes less: with 0.7.1 and 1.0.4 a message above about 4096 bytes and the input after it never arrived, without an error, and one of 8192 closed the connection, as it did with master 851a569. With 2048 all three took clipboard text of 9000 bytes and more, and TigerVNC 1.13.1 took 18 900 bytes with types 129 and 5.
- **`Channel::seal` counts messages**, so what it returned has to be sent whole and in order. The session keeps sealed bytes apart from the ones still to be sealed, and a send that was cut short goes on where it stopped.

The client's key has 2048 bits, is made for each connection and is dropped with the login (maintainer's call, #25, with the times below). The `rsa` crate is 0.10.0 or later, because earlier versions leak the private key through timing (RUSTSEC-2023-0071). Its `pkcs1v15_decrypt` is not blinded without the crate's own random source, which `justvnc-proto` leaves out for wasm; each key of the client's decrypts one number and is gone, so there is no series of decryptions to time. The server's key is kept, and is treated differently (`serving-a-viewer.md`, "RSA-AES"). Where the padding is wrong it returns made-up bytes instead of an error, so a changed random number is seen as a wrong length or as a hash message that does not decrypt, both `AlteredMessage`.

`justvnc-proto` has no random source. `ClientHandshake::accept_server_key` takes the client's key and random numbers from the caller, and `ClientSession::accept_server_key` gets both from the operating system (`getrandom`). `accept_server_key_with` is for a host that has its own, and for tests.

Measured on an i7-14700K with rsa 0.10.0 (#25):

| | release build | dev build |
|---|---|---|
| making a 2048-bit key | median 92 ms, at most 264 ms (n=60) | median 543 ms |
| 3072 bits | 320 ms | |
| 4096 bits | 676 ms | |
| decrypting AES-256-EAX, 8192-byte messages | 437 MB/s | 4 MB/s |
| decrypting AES-128-EAX, 8192-byte messages | 505 MB/s | |

What it costs a Proxy that relays full-screen updates is in `relaying-through-a-proxy.md`, "Encrypted logins to the Target". The time a key takes is why the tokio drivers make it on Tokio's blocking threads (`spawn_blocking`).

The expected bytes in `crates/justvnc-client/tests/rsa_aes.rs` come from pycryptodome (`interop/rsa_aes_answers.py`). With both random numbers fixed, every encrypted message is fixed but the two hashes, which depend on the RSA keys; those are made when the tests run.

RealVNC's own server was not tried. It gives its version as 4.x or 5.x, which is answered with 3.8 ("Versions", above), so a list of security types is expected from it. Whether RSA-AES is in that list, and whether this login works there, is not known.

## MS-Logon

Security types 113 (II), 118 (III) and 119 (IV), UltraVNC's logins with a Windows account, behind the feature `ms-logon` (#39). A server with `MSLogonRequired=1` offers no other login the session knows. II is in rfbproto ("MSLogonII Authentication"); III and IV were read in UltraVNC's server and viewer source at `1c98bda`, for behaviour only, since it is GPL. The login is in `justvnc_proto::client` (`client/ms_logon.rs`).

The expected bytes in the tests come from another implementation of the cryptography (`interop/ms_logon_answers.py`). The tests against a server are run by hand (`docs/development.md`, "UltraVNC"). Measured on 2026-12-29 (#39), each server in its own Windows Sandbox (Windows build 26100), with `NewMSLogon=0` and a local account in the allowed group:

| UltraVNC server | Type taken | Login and one full picture | Wrong password |
|---|---|---|---|
| 1.8.3.5-dev | IV | yes | "authentication rejected" |
| 1.8.3.2 | IV | yes | "authentication rejected" |
| 1.8.3.1 | III | yes | "authentication rejected" |
| 1.6.1.0 | II | yes, with `EnableDriver=0` | "authentication rejected" |

Without `EnableDriver=0` 1.6.1.0 logged the client in and then mostly sent no picture there. That is not the login or this client: a client written for the check, logged in with a VNC password and asking for Raw alone, got a picture in 2 of 8 connections, and in 5 of 5 with the setting.

What a server with MS-Logon on offers, read in the source by tag:

| UltraVNC server | MS-Logon types offered |
|---|---|
| 1.4.3.6, 1.6.1.0 | II |
| 1.8.2.6, 1.8.2.8, 1.8.3.0, 1.8.3.1 | III, II |
| 1.8.3.2, 1.8.3.3, 1.8.3.4 and `1c98bda` | IV, III |

The release notes give 1.8.2.3 as the first version with III. From 1.8.3.2 on, a client that picks II although it is not offered is taken through the exchange and then always refused. The lists also name types 17 and 117, which are not supported.

On the wire, after the client's security type:

- **The fields.** The user name has 256 bytes and the password 64: the text in UTF-8, a zero byte, and then random bytes in II and III, as rfbproto says for II, and zeros in IV. UltraVNC's own viewer sends zeros in all three; its servers read up to the zero byte.
- **II.** The server sends generator, modulus and public value, 8 bytes each, big-endian. The client sends its public value and the two fields in DES-CBC. The key is the shared secret with the bits of each byte reversed, as in VNC authentication, and the initialisation vector is the shared secret as it is, for each field anew.
- **III.** The server sends an X25519 public key, and the client its own and the two fields, encrypted as in II with the first 8 bytes of the SHA-256 of the shared secret in place of II's. UltraVNC's release notes speak of AES-256-GCM; the source of 1.8.2.6, 1.8.3.1, 1.8.3.4 and `1c98bda` uses DES.
- **IV.** The same keys. Each field goes in XChaCha20-Poly1305 without associated data, its 16-byte tag after it. The key (32 bytes) and the two nonces (24 bytes) are BLAKE2b hashes of those lengths, keyed with the shared secret, over `uvnc-mslogon4-key`, `uvnc-mslogon4-user` and `uvnc-mslogon4-passwd`.
- **SecurityResult** follows as after VNC authentication. Where the server has no reason of its own it sends "authentication rejected".

What the client does with it:

- **When it is taken.** Only by a handshake that was given random numbers for it (`with_ms_logon`), which only `ClientSession` does. The Proxy does not, so its bytes and errors stay the same even where another crate turns the feature on.
- **II only where the host allows it (maintainer's call, #39).** `ClientConfig::allow_ms_logon_ii` is off by default, and `ClientSession` hands it to `with_ms_logon` together with the random numbers. rfbproto says that II's 64-bit key exchange "can be cracked by modern computers immediately", and UltraVNC keeps its numbers below 2^31. Whoever records the login can get the Windows password from it. Where II is the only login left and is off, the error is `MsLogonIINotAllowed`, also where credentials are missing: a host that asked for them first would ask its user for a password it may not use. III and IV need no setting.
- **Order (maintainer's call, #39).** After every login that encrypts the session and after 130 and 6: IV, III, then VNC authentication and None in the server's order, then II.
- **Without a user name or a password** they are passed over where another login can be used. Where none can, the error is `CredentialsRequired`, or `PasswordRequired` where the server offers VNC authentication as well.
- **Nothing is cut.** A user name over 255 bytes or a password over 63 is `CredentialsTooLong` before a security type is sent. UltraVNC's viewer cuts them without a word, and the server then checks a password nobody typed.
- **The two fields in clear** are made when the server's numbers have arrived, not when the login is chosen, so that no second copy of the credentials waits in memory. They lie on the heap from the start and are wiped after use. As arrays passed by value they left the password on the stack of a release build: 4 to 6 copies once the login was chosen, 2 to 3 once it was answered, and none as they are now (counted by a probe outside the repository, x86_64 Windows, rustc 1.101, #39). No test holds this, since reading a dead stack is undefined behaviour.
- **Server numbers that give no key** end the login with `InvalidMsLogonKey` before the client answers: an X25519 key whose shared secret is zero, which UltraVNC's viewer refuses too, and in II a modulus of 0.
- **Nothing says which server it is**, and the session after the login is not encrypted: `is_encrypted` is `false`, and `requiring_encryption` refuses all three.
- **The random numbers** come as a function that fills a buffer, not as a random number generator, so that `justvnc-proto` keeps no random source and needs no trait for one. `ClientSession` gives it the operating system's (`getrandom`), and `with_host_and_random` is for a host that has its own, and for tests.
- **Outside ASCII.** A password with "é비밀" in it was taken by all four servers. The user name "vnctést" was refused by all four and "vnc시험" by the three it was tried on (not 1.8.3.2), although Windows itself took both accounts where that was checked (all but 1.8.3.2). The log of 1.8.3.1, 1.8.3.2 and 1.8.3.5-dev holds the name as the UTF-8 that was sent, and the refusal comes from the account check. In the source of 1.8.3.4 part of that check converts the name with the C library's locale instead of UTF-8, which would explain it. `NewMSLogon=1`, the other check, was not tried.

Not known yet: whether a client learns that its account may only watch (in the source the server turns that client's input off without a message).

## What the host gives during the login

A host may give `ClientSession` a key, a pointer position, clipboard text or an update request before `Event::Connected`. The session holds them until the login is done, in every login (maintainer's call, #25). Sent at once they would go out in clear in the middle of the handshake, a password typed or copied by the user among them, even where the session is encrypted a moment later, and the server would read them as handshake bytes.

They go out after the session's own SetPixelFormat and SetEncodings: an update request sent before SetPixelFormat could be answered in the server's own format. After a login that failed they are never sent.

## TLS in the tokio drivers

`justvnc_client::tokio::connect_tls` does what `Event::StartTls` asks for, and `justvnc_proxy::tokio::serve` what `Event::StartTargetTls` does, both behind the feature `tls`. The TLS itself is in the crate `justvnc-tls`, with rustls: it runs the handshake and returns the certificate with the operating system's verdict, and each driver decides whom to ask. It is a crate of its own because the Proxy must not depend on the client role, which decodes. The other side of TLS, with a host's certificate, is there too (`serving-a-viewer.md`, "TLS").

- **The certificate is judged after the TLS handshake.** rustls checks a certificate in a synchronous call and cannot wait there for a person's answer. The verifier given to it keeps the certificate and checks only that the server holds its key (the handshake signature). The operating system's verdict (`rustls-platform-verifier`) and the caller's answer come next, before the session is told that TLS is up. Until then the session gives out no credential.
- **What counts as untrusted.** Every failure of the operating system's check, one that could not run included: on Linux without CA certificates the verifier cannot be made at all. The caller is then asked. The check blocks, on Windows with revocation lookups over the network, so it runs on Tokio's blocking threads.
- **A trusted certificate is not shown to `connect_tls`'s caller** (the Proxy's program is asked about every one). The maintainer decided that only an untrusted one is. A fingerprint the caller stored is therefore not compared where the operating system trusts the certificate for the server's name, and a change from the stored certificate to a trusted one goes unnoticed.
- **A certificate of X.509 version 1 fails with `ConnectError::Tls`**, in the Proxy with `TargetFailure::Tls`, no credential sent, and the caller is not asked. rustls checks the handshake signature with rustls-webpki, which reads the certificate for it and takes only version 3 (`UnsupportedCertVersion`, `version3` in `src/cert.rs` of 0.103.17). Tried with a version 1 and a version 3 certificate of the same key: the caller was asked about the second only.
- **The reason is escaped.** rustls's text can hold names from the server's certificate as they are, terminal escapes among them.
- **No session resumption.** A resumed TLS session shows no certificate to judge.
- **A close without `close_notify`** reaches a driver as `UnexpectedEof`, and is reported as on a plain stream: `Closed` in the client role, `Ended::TargetClosed` in the Proxy.
- **A driver that ends TLS sends `close_notify`** (RFC 8446 6.1; #46): after a refused certificate, a failed login, an error or the end of a relayed session, in the client role, the server role and on both legs of the Proxy. All of them do it with `MaybeTls::close`. tokio-rustls sends nothing when its stream is dropped. Where the TLS handshake itself fails, rustls has sent its own alert, or the other side has closed.
- **What the host holds, the host closes.** After the login the client role's and the server role's `Connection` is the host's, and dropping it cannot send anything, since that takes waiting. `Connection::close` ends it with `close_notify`, and `MaybeTls::close` does so for a stream taken out with `into_parts`. A future of `connect_tls`, `accept_tls`, `serve` or `serve_tls` that is dropped ends TLS without it.
- **It is waited for up to 5 seconds**, so that a peer that does not read cannot hold the end up. The 5 is **not measured**. The timeout needs the runtime's timer, and a runtime without one (`enable_time`) panics where a timeout is made. The TLS handshake therefore checks for it on every connection: otherwise such a host would find out only at its first refused login.
- **A plain stream is only dropped**, by `MaybeTls::close` too.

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

A TightVNC Server on the developer machine may already own port 5900, and a probe there silently talks to it instead of the container. Publish the containers on other ports (`-p 15900:5900` to `-p 15903:5900`) and point `JUSTVNC_TIGERVNC_ADDR`, `JUSTVNC_TIGERVNC_AUTH_ADDR`, `JUSTVNC_TIGERVNC_TLS_ADDR` and `JUSTVNC_TIGERVNC_RSA_ADDR` at them. CI has no such server and uses 5900 to 5903.
