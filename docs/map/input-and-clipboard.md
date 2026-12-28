# Input and clipboard

What a client sends besides update requests, and the two small server messages that are not updates. Encoding: `justvnc_proto::client_message::{key_event, pointer_event, client_cut_text, extended_client_cut_text}`. Framing: `ServerMessageReader` (Bell, ServerCutText). Latin-1 text: `justvnc_proto::CutText`. UTF-8 text: `justvnc_proto::extended_clipboard` (messages), `justvnc_decode::clipboard` (zlib) and `justvnc-client/src/clipboard.rs` (what the session answers). A minimal host that uses all of it: `justvnc-client/examples/viewer.rs`.

## Rules taken from the specs

- **KeyEvent** carries an X11 keysym, whatever the platform (RFC 6143 §7.5.4). The library takes the keysym as given; choosing it (layouts, dead keys, Ctrl+letter) is the host's job, and the example shows one way to do it. Latin-1 characters are their own keysym; any other Unicode character is `0x01000000` plus its code point.
- **PointerEvent** puts buttons 1 to 8 in bits 0 to 7. A wheel step is a press and release of button 4 (up) or 5 (down), so it is two PointerEvents.
- **Cut text is Latin-1 with LF line ends**, both ways (§7.5.6, §7.6.4), unless Extended Clipboard is in use (below). `CutText::from_text` refuses a character Latin-1 cannot hold (`NotLatin1`) instead of replacing it: a silent `?` would corrupt the clipboard without anyone noticing. It turns CRLF into LF because the rule belongs to the protocol, not to each caller; Windows clipboards are CRLF. A lone CR is kept.
- **ServerCutText length** is a peer-chosen U32, checked against `max_cut_text_length` (default 1 MiB, vnc-rs's figure too) before the text is waited for. In the client role a longer text costs only itself: framing returns the count of bytes to drop (`Framed::OversizedCutText`), the session drops them as they come, reports `Event::CutTextTooLong` and goes on. TigerVNC's viewer 1.15.0 (limit 256 KiB) goes on too, once the whole text has arrived, and so does libvncclient since `96087d746f58` (1 MiB); its 0.9.14 ends the session.
- **Only a caller that asks for it gets `OversizedCutText`** (`ServerMessageReader::with_oversized_cut_text`); any other gets `LimitExceeded`. The Proxy and replay do not ask, so a Target's text over the limit ends a relayed session. The Proxy would otherwise hand the piece to `Tap::target_update`, where a Tap that filters clipboard text does not look for it.
- **A negative length never becomes `OversizedCutText`.** To a reader without Extended Clipboard it is the extension's mark, from a server that was not offered the extension, and not the length of a text. Read as a U32 it is over any limit below 2 GiB, so it ends in `LimitExceeded`.

## Extended Clipboard

The client role always offers the Extended Clipboard pseudo-encoding (0xC0A1E5CE), and text then crosses as UTF-8 (rfbproto, "Extended Clipboard Pseudo-Encoding"). A ServerCutText or ClientCutText whose length is negative holds flags that name one action (*caps*, *request*, *peek*, *notify*, *provide*) and the formats it is about. The host hands over and receives plain strings; the session does the rest. The Proxy and the server role do not have it (#43), so a Viewer connected through a Proxy has Latin-1 only.

- **When the server takes UTF-8**: once its *caps* list text and *provide*. They arrive after the handshake, in answer to SetEncodings, so text given to the session before `Event::ServerTakesUtf8` goes as Latin-1 or is refused with `NotLatin1`.
- **Sending** is a *notify*; the text goes when the server sends a *request*. TigerVNC sends one only when an X program asks for the selection, so a host that does not keep reading events blocks a paste on the server.
- **A server whose *caps* lack *notify*** gets the text unasked: an ordinary Latin-1 message if it fits Latin-1, then a *provide*. This is libvncserver 0.9.14 (x11vnc 0.9.16), which announces the extension and drops the *provide*: the Latin-1 message is what arrives there. Nothing on the wire shows the drop, so text outside Latin-1 is lost without an error.
- **The size such a server's *caps* gave bounds each of the two on its own**: the Latin-1 bytes of the one (LF line ends, no NUL), the uncompressed bytes of the other (CRLF and the NUL). The *provide* is always the longer, so Latin-1 text just under the size goes as the Latin-1 message alone, which is a success. Where neither fits, nothing is sent and the host gets `CutTextError::TooLong`; a size of 0 refuses all text but the empty one. x11vnc gives 1 MiB and closes the connection at a longer ClientCutText (libvncserver 0.9.14, `rfbserver.c:2842`), so the Latin-1 message has to keep to the size although rfbproto defines it for *provide*. The refused text is kept and answers a later *request*, since rfbproto bounds only what is sent unasked.
- **The session's text is dropped once the server has its own**: at a *notify* that lists text, a Latin-1 ServerCutText, or a *provide* nobody asked for, one too long to take included. A *provide* that answers a *request* does not drop it, because the *notify* before it already did, and text the host sent since then is newer. Dropping it there would leave the server's next *request* unanswered and the paste waiting.
- **Requests that arrive in the same bytes get one *provide***. A *request* is 12 bytes and its answer can be megabytes, so a hostile server could otherwise make the client queue gigabytes.
- **The wire form of text** has CRLF line ends and a terminating NUL, both counted in its size. Exactly one trailing NUL is removed; invalid UTF-8 becomes U+FFFD.
- **Each *provide* is its own zlib stream**, ended by a sync flush. libvncserver 0.9.14 closes the connection at a finished stream ("zlib inflation error"); TigerVNC sends and takes unfinished ones. Incoming streams are read only as far as the text, so either ending is accepted, and what follows the text is not checked.
- **Two limits.** `max_cut_text_length` bounds the size inside the stream, checked before anything of that size is allocated. The message on the wire may be twice that and 1 KiB: a deflate literal costs at most 9 bits in a fixed block, and a stored block costs 5 bytes, so only a server that cuts its stream into blocks of a few bytes goes past it. A longer message is not buffered: framing returns its flags and the count of bytes to drop (`Framed::OversizedExtendedCutText`), which keeps `ServerMessageReader` free of partly read messages. Over either limit the session reports `Event::CutTextTooLong` and goes on.
- **A message that names no action, two actions or an unknown one ends the session** (*caps* may be combined with others). The spec forbids it, and TigerVNC and noVNC end the session there too. A message over the wire limit is skipped without this check.

The tokio adapter's `next_event` now writes answers, so a cancelled call can stop in the middle of one. The session owns the unsent bytes, and `AsyncWriteExt::write_all_buf` removes from them only what the stream took (its "Cancel safety" section), so the next call on the connection goes on from there, and `into_parts` keeps them.

## What TigerVNC was seen to do

Probed against TigerVNC 1.13.1 in `interop/tigervnc` (see `docs/development.md`):

- ClientCutText in Latin-1 lands in both X selections, CLIPBOARD and PRIMARY, converted to UTF-8.
- To a client without Extended Clipboard, a change to the X clipboard is sent as ServerCutText in Latin-1. Invalid UTF-8 in the selection arrives as `?`. With it, a *notify* is sent, and a *provide* once requested. Its *caps* are `0x1f000001` with size 0.
- A client's ClientCutText is **not** relayed to other VNC clients, so a test cannot check clipboard sending through a second connection. It has to read the X selection (`xsel`).
- It normalises CRLF to LF on its own, so the interop test cannot catch a client that forgets to. The session test can.
- One `xkbbell` arrives as **three** Bell messages.
- To a client that does not ask for the cursor's shape (`framebuffer-updates.md`, "The cursor"), PointerEvent moves the cursor Xvnc draws into the framebuffer (top-left 7 pixels above and left of the pointer), but only after the X server has handled the event. The first update after a PointerEvent can still show the old position, and an incremental update request is never answered when nothing changed. The pointer test therefore asks for full updates until the cursor appears, and puts the pointer back at the centre afterwards: the server outlives a test run, and the frame test expects the centre.

## What Xtightvnc was seen to do

Probed against Xtightvnc 1.3.10 in `interop/tightvnc`, which has no Extended Clipboard, with a limit of 1000 bytes:

- It sends ServerCutText when the X cut buffer 0 changes (`xclip -selection buffer-cut -i`; the image has no `xclip`, so it was installed for the probe), and nothing when CLIPBOARD or PRIMARY does.
- A text of 1000 bytes arrived. Texts of 1001 and 200 000 bytes were each reported as `Event::CutTextTooLong`, and the text after them and a framebuffer update arrived in the same session.

## Fixture

`tigervnc-3.8-none-cut-text-and-bell` comes from `interop/record_server_messages.py`, run while `printf 'from-x\n\303\251' | xsel -i -b` and then `xkbbell` executed in the container.

`tigervnc-3.8-none-extended-clipboard` comes from the same script with `--extended-clipboard`, run while `xsel -i -b` took "첫째 줄\n둘째 줄" (written as `printf` octal escapes). Its client bytes hold the script's own *caps* and *request*.
