# Relaying through a Proxy

How `justvnc_proxy::ProxySession` takes a Viewer to a Target and relays between them (ADR-0003). The viewer leg is `justvnc_proto::server::ServerHandshake`, the target leg `justvnc_proto::client::ClientHandshake`; after both, each direction is framed with `ClientMessageReader` and `ServerMessageReader` and forwarded byte for byte. Nothing is decoded, and CI checks what `cargo tree` shows under `justvnc-proxy`. With any features on there is no flate2, miniz_oxide, zune-jpeg or `justvnc-decode`, and nothing that only MS-Logon needs (x25519-dalek, curve25519-dalek, chacha20poly1305, chacha20, poly1305, blake2). With `tokio` alone there is no TLS library either (`justvnc-tls`, rustls, tokio-rustls, aws-lc-rs) and none that RSA-AES needs (rsa, aes, eax, sha1, sha2): those come with the features `tls` and `rsa-aes`.

The target leg chooses VeNCrypt or RSA-AES only where the host says it can judge the Target ("Encrypted logins to the Target", below), and never MS-Logon (`rfb-handshake.md`, "VeNCrypt", "RSA-AES" and "MS-Logon"). Cargo builds `justvnc-proto` once for a whole program, so a client role beside the Proxy can turn features on for it that the Proxy's host did not ask for: what keeps the Proxy's bytes and errors the same is that it does not make the calls that allow those logins (`chooses_no_encrypted_login_for_a_host_that_cannot_judge_the_target` and `never_chooses_ms_logon` in `tests/relay.rs`, run with all features).

## The handshake

1. The Viewer is offered `ProxyConfig::security` only.
2. A login with credentials is reported as `Event::Authenticate`, and the host decides with `accept` or `reject`, as in the server role. The logins without any, None and X509None, wait for the host too (`ServerHandshake::confirming_none`), so both paths reach the same point.
3. `Event::TargetNeeded`: only now does the host connect to the Target and call `connect_target` with a `TargetLogin`: the Target's own user name and password, and which logins the host allows. `connect_target` does nothing before this event; a host that calls it early must not get a Viewer through security it never decided (`never_tells_the_viewer_it_passed_before_the_host_decided`).
4. The Viewer's SecurityResult is held until the Target's ServerInit arrives. That is what lets a Target failure reach the Viewer as a failed connection: under 3.8 the Viewer is told "Connection to the Target failed"; before 3.8, after None outside TLS, there is no SecurityResult to fail, so the host just closes. The Target's own reason is not passed on, since it describes the Target, not the Viewer's credentials. A Target that closes the connection during the login is such a failure too. The host refuses a Target it cannot reach with `refuse(reason)`, and that reason is passed on.
5. What the Viewer sends from `TargetNeeded` to `TargetConnected` is kept and relayed afterwards, up to 64 KiB. More ends the session with `Error::TooMuchFromViewer`, which the Tap and the program see; the Viewer is only disconnected. Without a limit a Viewer could fill the Proxy's memory for as long as a Target stays silent or a judging function waits: 128 MiB sent was 128 MiB kept. A correct Viewer sends one byte in that time, ClientInit. Bytes that reached the session in the same call as the Viewer's choice of security are not counted; from the tokio driver that is at most one read of 64 KiB. **Maintainer's call (#54)**: the limit and its size.
6. The Viewer gets the Target's ServerInit unchanged.

The Target is sent ClientInit with `ProxyConfig::shared` (default true, so other users of the Target stay connected), because the Viewer's own ClientInit comes only after its SecurityResult, which waits for the Target.

## Encrypted logins of the Viewer

The viewer leg offers the server role's logins (`serving-a-viewer.md`, "Encrypted logins"), and the two legs are encrypted independently of each other (#46). `Event::StartViewerTls` asks the host for TLS, answered with `viewer_tls_started`. `Event::ViewerAuthenticated { encrypted }` says what the leg became, so an audit log has it even where the Target is never reached.

- **After RSA-AES 5 and 129** a `Channel` lies between the Viewer's bytes and the message reader, as on the target leg, and the Tap sees plaintext. A leg inside TLS has one that passes the bytes on, and an unencrypted leg has none, for the reason given for the target leg below.
- **`tokio::serve_tls`** is `serve` with a `ServerCertificate`. A TLS handshake that fails is `ProxyError::ViewerTls` to the program and `CloseReason::ViewerLost` to the Tap; a Viewer that closes during it is `ViewerClosed` to both.
- **What the Viewer is told is written before an error is returned.** A 3.3 Viewer is refused with a reason in the same step that ends the session.

## Encrypted logins to the Target

With VeNCrypt's certificate subtypes or RSA-AES the target leg is encrypted (#54). Which one is taken, and what each protects, is in `rfb-handshake.md`; the Proxy adds nothing to that order.

- **The host judges the Target.** `TargetLogin::tls` and `TargetLogin::server_keys` say that the host can judge a certificate or a key; both are off by default, and then the Proxy sends the bytes it sent before it knew these logins. `Event::StartTargetTls` asks the host for TLS, answered with `target_tls_started`, and `Event::TargetKey` shows the Target's key, answered with `accept_target_key`. Until the answer nothing more is sent to the Target, so it gets no credential. `fail_target` is the other answer.
- **Asked about every certificate and key (maintainer's call, #54).** The client role asks its caller only about a certificate the operating system does not trust. The Proxy's host is asked about a trusted one too, and is told whether the system trusts it and, if not, why. No answer is a refusal.
- **Encryption can be demanded.** By default a Target without an encrypted login is still logged in to, and `TargetConnected::encrypted` says which it was: `true` after a certificate subtype or RSA-AES 5 and 129, `false` after 6, 130, VNC authentication and None. With `require_encryption` such a login fails before a credential is sent. Demanded without a host that can judge, it always fails.
- **The Viewer is told nothing of it.** A refused certificate or key, a name that cannot be checked, a failure of TLS before the login is done and an RSA key the Proxy cannot make for itself (`TargetFailure::NoClientKey`; maintainer's call, #54) are "Connection to the Target failed" to the Viewer. The Tap (`Event::Closed`) and the program (`serve`'s error) get the reason as `Error::TargetLogin(TargetFailure)`.
- **Every error of the Target's stream during the login is such a failure**, whether the login is encrypted or not: `TargetFailure::Tls` in TLS, since a server can refuse the client after its own handshake, and `TargetFailure::Io` outside it (maintainer's call, #54). A Target that closes the connection is `TargetClosed` to the Tap and the program. After the login an error of its stream is `ProxyError::Io` to the program and `CloseReason::TargetLost` to the Tap ("Lifecycle", below).
- **The Tap sees plaintext.** After an encrypted login a `Channel` lies between the Target's bytes and the message reader, in both directions. It decrypts RSA-AES 5 and 129 and passes on what TLS already decrypted. An unencrypted leg has none, because the copy it makes costs time: a 1920x1080 Raw update took 5.35 ms with it and 4.62 ms without (4.74 ms before #54), each the median of 10 runs alternated on the machine below. RSA-AES messages are decrypted one at a time, so what came before a changed one still reaches the Viewer, and the changed one ends the session (`MessageError::AlteredMessage`).

What RSA-AES costs a Proxy, measured with a 1920x1080 screen sent whole as one Raw update of 32 bits a pixel (8.3 MB, in messages of 8192 bytes, fed to `ProxySession` 64 KiB at a time, as the tokio driver reads), on an i7-1360P with Rust 1.101.0, five runs each. Reading the socket and writing to the Viewer are not in it. The first row was measured while an unencrypted leg still had a `Channel`.

| target leg | release build | dev build |
|---|---|---|
| not encrypted | 3.6 to 5.2 ms an update | 6 to 9 ms |
| AES-128 (type 5) | 11.4 to 12.8 ms | 1.24 to 1.36 s |
| AES-256 (type 129) | 13.5 to 14.0 ms | 1.27 to 1.35 s |

A release build therefore spends about 9 ms more on such an update with type 129. A dev build takes over a second for it. Compressed encodings send fewer bytes and cost less in proportion.

## Narrowing SetEncodings

The Viewer's SetEncodings is rewritten to the encodings the Proxy can frame, in the Viewer's order: Raw, CopyRect, Tight, ZRLE, DesktopSize, LastRect, and Tight's quality (-32 to -23) and compression (-256 to -247) levels. The levels change only what is inside a Tight rectangle, which frames from its own lengths. The comment left on #13 from #11 said the quality level was dropped; that was wrong, and it is kept. Everything else is dropped: TightVNC Viewer 2.8.85's list loses RRE (5), Hextile (2), PointerPos (-232) and Cursor (-239).

## Framing the Target in the Viewer's terms

The target-leg reader frames in the pixel format the Viewer asked for and with LastRect only if the Viewer offered it, because that is what the Target encodes for. Both change with the Viewer's messages: `ServerMessageReader::set_pixel_format` and `set_last_rect` take effect from the next message on. rfbproto has the client send SetPixelFormat only with no update request outstanding, so no update is under way at that point; the deferral keeps a Viewer that breaks the rule from misframing the update already in flight. It cannot help when that update's header has arrived but its first rectangle has not, because the reader reads the header again then.

A SetPixelFormat that is colour-mapped or not valid is refused (`Error::UnsupportedPixelFormat`) and not forwarded: a colour-mapped Target would send SetColourMapEntries, which is not framed.

## The Tap

The host's `Tap` sees each framed message after narrowing has been decided but before anything is forwarded, and answers `Verdict::Forward`, `Drop`, `Replace(message)` or `End(reason)`. A replacement from the Viewer side goes through the same handling as a message the Viewer sent: a SetEncodings is narrowed and sets LastRect on the target-leg reader, and a SetPixelFormat is checked and sets the reader's format. Otherwise a Tap that took LastRect out would leave the reader expecting it, and the stream would desynchronise.

**Maintainer's call (#14):** the pieces of a FramebufferUpdate (rectangles, copies, DesktopSize, the update's end) are shown to `Tap::target_update`, which can only forward them or end the session. Dropping or replacing one would mean holding the whole update to rewrite its count, delaying the screen by an update's worth and keeping up to the limits in memory, and replacing a Tight or ZRLE rectangle would break the zlib stream the Viewer carries across rectangles. The maintainer was shown that option, and not showing updates to the Tap at all. Bell and ServerCutText from the Target, and every message from the Viewer, can be dropped or replaced.

After its verdict the Tap is also told what crossed: `relay_started` with the ServerInit once both handshakes are done, then `forwarded_to_viewer` and `forwarded_to_target` with the bytes of each message as forwarded (narrowed, or replaced). A Recording is built from these (`recording-sessions.md`).

## Lifecycle

The session reports `StartViewerTls` where the Viewer chose a login over TLS, `ViewerAuthenticated { encrypted }` (after `accept`, or a login without credentials), `TargetNeeded`, `StartTargetTls` or `TargetKey` where the login needs the host, `TargetConnected { desktop, encrypted }` (the Target's ServerInit, and whether the target leg is encrypted) and, once and last, `Closed { reason }`. The reason is `ViewerClosed` or `TargetClosed`, which only the host can know and reports with `viewer_closed` and `target_closed`; `ViewerLost(reason)` or `TargetLost(reason)` where a connection failed with an error, reported with `viewer_lost` and `target_lost`; `Refused(reason)` after `reject` or `refuse`; `Ended(reason)` from the Tap; or `Failed(error)`. The tokio driver tells the Tap each event through `Tap::event`, for audit logs, and returns `Ended::ByTap(reason)` when the Tap ends a session.

**However `serve` ends, the Tap gets `Closed` once (maintainer's call, #54).** Everything `serve` returns passes through one place, which tells the session of a connection that failed and the Tap of the events that are left. An error of the Viewer's stream is `ViewerLost` at any time. One of the Target's stream is `TargetLost` after the login, and a failed login before that. `serve` returns `ProxyError::Io` with the original error for both, and the Tap gets the error's text. The maintainer was also shown using `ViewerClosed` and `TargetClosed` for them, and a variant of `Error`. Where a session has already ended and sending its last bytes then fails, `serve` returns the error of the stream and the Tap gets the first reason. A `serve` whose future is dropped tells the Tap nothing.

## Passwords

**Maintainer's call (#13):** `Password` overwrites its bytes with zeros when dropped (the `zeroize` crate), because the Proxy holds the Target's real password for a whole session. The maintainer was shown keeping #3's decision to leave it out, and told that zeroing on drop does not reach copies a `Vec` left behind when it grew. The comment that raised it said zeroize was already a dependency through `des`; it was not, so this added it. The test checks `ZeroizeOnDrop` only: reading freed memory to watch the zeros would be undefined behaviour.

## The tokio driver

`justvnc_proxy::tokio::serve` runs one Viewer: the viewer leg, then `connect`, then both legs in a `select!` over the two reads, which are cancel-safe; writes happen after the select, so none is ever cancelled.

`connect` returns a `Target`: the stream, the name the Target was reached by, the credentials, whether encryption is demanded, and the function that judges the Target. Without that function neither `tls` nor `server_keys` is offered to the session. The types exist without the features `tls` and `rsa-aes`, so a program builds whichever another crate turned on.

- **One function for certificates and keys**, asked once a session, since a Target shows one or the other. It is a boxed `FnOnce` and not a type parameter of `serve`, so a program that needs none names no type for it.
- **It may take its time.** While it is awaited, and during the TLS handshake and the making of the Proxy's RSA key, the driver keeps reading the Viewer: a Viewer that leaves, or sends more than the limit under "The handshake", ends the session and drops the question.
- **The name is checked only where TLS starts (maintainer's call, #54).** There a name that is neither a DNS name nor an IP address, such as an IPv6 address with a zone, fails the login (`TargetFailure::InvalidName`) before the TLS handshake. A Target without encryption or with RSA-AES needs no such name and is logged in to.
- **TLS is `justvnc-tls`**, the crate the client role's driver uses (`rfb-handshake.md`, "TLS in the tokio drivers").
- **Both legs end TLS with `close_notify`**, however the session ends, and at the same time, so that one that does not read does not delay the other. This comes after the Tap got `Closed`, and an unencrypted Viewer is disconnected before the Target's TLS is closed: neither waits for a Target that does not read (`a_target_that_stops_reading_holds_up_neither_the_end_nor_the_viewer`, `a_viewer_that_stops_reading_holds_up_neither_the_end_nor_the_tap`).

`authenticate` and `connect` are plain closures returning futures, with the credentials passed by value. The first version took async closures over references (`AsyncFnMut(&[u8; 16], &[u8; 16])`); a closure that borrowed captured state then made `serve`'s future not `Send`, so it could not go to `tokio::spawn`, which is how a host serving many Viewers runs it. The server role's `accept` changed the same way. `serve_can_be_spawned` and `accept_can_be_spawned` compile only while that holds.

## Recordings

The relay tests join a real Viewer's recording (TightVNC Viewer 2.8.85, from #11) to real servers' recordings (TigerVNC 1.13.1, from the client role's fixtures). What the Proxy sends each way must equal what the other side recorded: the Target's bytes reach the Viewer unchanged, the Viewer's reach the Target with SetEncodings narrowed, and the target-leg handshake equals the recorder's, whose VNC authentication response came from pycryptodome's DES and was accepted by TigerVNC. CI also runs justvnc's client role through the Proxy to TigerVNC (`crates/justvnc-proxy/tests/interop.rs`): the frame test, a Target password injected for a Viewer with a token, clipboard text, and the frame test over each certificate subtype and each RSA-AES type.

No session with the Targets ACRA connects to has been recorded yet; that is a later issue (maintainer's call, #13).
