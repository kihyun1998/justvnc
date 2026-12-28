# Input and clipboard

What a client sends besides update requests, and the two small server messages that are not updates. Encoding: `justvnc_proto::client_message::{key_event, qemu_extended_key_event, pointer_event, client_cut_text, extended_client_cut_text}`. Framing: `ServerMessageReader` (Bell, ServerCutText). Which message a key goes out as: `justvnc-client/src/key_positions.rs`. Latin-1 text: `justvnc_proto::CutText`. UTF-8 text: `justvnc_proto::extended_clipboard` (messages), `justvnc_decode::clipboard` (zlib) and `justvnc-client/src/clipboard.rs` (what the session answers). A minimal host that uses all of it but key positions: `justvnc-client/examples/viewer.rs`.

## Rules taken from the specs

- **KeyEvent** carries an X11 keysym, whatever the platform (RFC 6143 §7.5.4). `key_event` sends the keysym as given (`key_event_with_position` can send another, see "Key positions"); choosing it (layouts, dead keys, Ctrl+letter) is the host's job, and the example shows one way to do it. Latin-1 characters are their own keysym; any other Unicode character is `0x01000000` plus its code point.
- **PointerEvent** puts buttons 1 to 8 in bits 0 to 7. A wheel step is a press and release of button 4 (up) or 5 (down), so it is two PointerEvents.
- **Cut text is Latin-1 with LF line ends**, both ways (§7.5.6, §7.6.4), unless Extended Clipboard is in use (below). `CutText::from_text` refuses a character Latin-1 cannot hold (`NotLatin1`) instead of replacing it: a silent `?` would corrupt the clipboard without anyone noticing. It turns CRLF into LF because the rule belongs to the protocol, not to each caller; Windows clipboards are CRLF. A lone CR is kept.
- **ServerCutText length** is a peer-chosen U32, checked against `max_cut_text_length` (default 1 MiB, vnc-rs's figure too) before the text is waited for. In the client role a longer text costs only itself: framing returns the count of bytes to drop (`Framed::OversizedCutText`), the session drops them as they come, reports `Event::CutTextTooLong` and goes on. TigerVNC's viewer 1.15.0 (limit 256 KiB) goes on too, once the whole text has arrived, and so does libvncclient since `96087d746f58` (1 MiB); its 0.9.14 ends the session.
- **Only a caller that asks for it gets `OversizedCutText`** (`ServerMessageReader::with_oversized_cut_text`); any other gets `LimitExceeded`. The Proxy and replay do not ask, so a Target's text over the limit ends a relayed session. The Proxy would otherwise hand the piece to `Tap::target_update`, where a Tap that filters clipboard text does not look for it.
- **A negative length never becomes `OversizedCutText`.** To a reader without Extended Clipboard it is the extension's mark, from a server that was not offered the extension, and not the length of a text. Read as a U32 it is over any limit below 2 GiB, so it ends in `LimitExceeded`.

## Key positions

A keysym says what a key means, and a virtual machine needs to know which key it was. With rfbproto's QEMU Extended Key Event (-258) the client sends the keysym and the key's position in one message (type 255, submessage 0). `ClientConfig::key_positions` offers it, and `ClientSession::key_event_with_position` sends it (#21).

What a guest gets, by the key trace of QEMU 9.1.2 without `-k` (`-trace vnc_key_event_ext -trace vnc_key_event_map -trace input_event_key_qcode`), from the same calls to the session with the setting off and on:

| Keysym and position given | Off: KeyEvent | On: both |
|---|---|---|
| Hangul, 0x72 | `unmapped` ("no scancode found") | `lang1` |
| ö, 0x27 | `unmapped` | `semicolon`, the key a German keyboard has ö on |
| y, 0x2c | `y` | `z`, the key a German keyboard has y on |
| Right, 0xcd; Pause, 0xc6; Print, 0x54 | `right`; `pause`; `print` | the same |
| no keysym, 0x56 | nothing sent | `less` |

- **Off by default** (maintainer's call), because QEMU sends an update without pixels ahead of the picture where the setting is on (`framebuffer-updates.md`, "What the session sends by itself"). A host that asks for one full update and stops at the first complete one would get no picture.
- **The host gives the position**, as it gives the keysym (maintainer's call). The library holds no table of any operating system's key numbers.
- **A position is an XT scancode as rfbproto encodes it**: one byte as it is, and one after 0xe0 with the high bit set. Every such value fits in 8 bits, so the call takes 8, and a raw 0xe04d cannot be given by mistake.
- **Position 0 means not known, and goes as a KeyEvent.** rfbproto forbids the extended message without a known position, and QEMU gives the guest an `unmapped` key for one with 0.
- **Keysym 0 means that the key has none.** rfbproto allows it beside a position. A KeyEvent has nothing else to say, so none is sent.
- **The keysym always has to be right**, and no event says that the server takes positions, since a server that takes them may still go by the keysym. TigerVNC 1.13.1 does unless started with `-RawKeyboard=1`, and QEMU does where `-k` sets a layout.
- **A key is released the way it was pressed.** The rectangle can arrive while a key is down. On QEMU, y pressed by KeyEvent and released by position 0x2c left y down. The session therefore remembers, for each position that is held (at most 255), which message pressed it, and sends that key's repeats and its release by the same one.
- **The session releases the keysym it told the server** (maintainer's call, 2026-12-28), by either message. Shift pressed or let go changes the keysym of a key that is held, and a server that goes by the keysym takes the new one for another key. So the session remembers the last keysym it sent for each position that is held. A press with another keysym first releases the remembered one, and a release carries the remembered one, whatever the host gives. A repeat with keysym 0 names no other key: by KeyEvent nothing is sent, and by the extended message it carries the remembered keysym.
- **Which servers leave a key down without that**: 2 pressed at 0x03, then Shift, then the repeat as quotedbl, as on a German keyboard. Sent as given by `key_event`, this left a key down on TigerVNC 1.13.1 (with and without `-RawKeyboard=1`) and on QEMU 9.1.2 (with and without `-k en-us`). By the extended message, sent as given, only QEMU with `-k en-us` did. With `key_event_with_position` none of the four did by either message, nor when Shift was let go before the key, nor with a and A.
- **Keeping the first keysym instead was rejected**: a, then Shift and the repeat, then sends a while Shift is down, and TigerVNC and QEMU press Caps Lock for it and leave it on.
- **`key_event` knows no position**, so there the host has to release the keysym that it pressed.
- **What is given during the login goes as KeyEvents**, since the server has not spoken yet.
- **The server says that it takes positions with a rectangle** (`framebuffer-updates.md`, "Rules taken from the specs"). The Proxy takes the pseudo-encoding out of the Viewer's SetEncodings, so a session through one sends KeyEvents.

Who has it, read in their source for #21: TigerVNC, QEMU, neatvnc (wayvnc) and libvncclient. Not found in libvncserver's server. Not run: wayvnc, macOS and Windows servers, and what a guest's operating system makes of the key.

## Extended Clipboard

The client role offers the Extended Clipboard pseudo-encoding (0xC0A1E5CE) where its host shares the clipboard (see "Turning the clipboard off"), and text then crosses as UTF-8 (rfbproto, "Extended Clipboard Pseudo-Encoding"). A ServerCutText or ClientCutText whose length is negative holds flags that name one action (*caps*, *request*, *peek*, *notify*, *provide*) and the formats it is about. The host hands over and receives plain strings; the session does the rest. The Proxy and the server role do not have it (#43), so a Viewer connected through a Proxy has Latin-1 only.

- **When the server takes UTF-8**: once its *caps* list text and *provide*. They arrive after the handshake, in answer to SetEncodings, so text given to the session before `Event::ServerTakesUtf8` goes as Latin-1 or is refused with `NotLatin1`.
- **Sending** is a *notify*; the text goes when the server sends a *request*. TigerVNC sends one only when an X program asks for the selection, so a host that does not keep reading events blocks a paste on the server.
- **A server whose *caps* lack *notify*** gets the text unasked: an ordinary Latin-1 message if it fits Latin-1, then a *provide*. This is libvncserver 0.9.14 (x11vnc 0.9.16), which announces the extension and drops the *provide*: the Latin-1 message is what arrives there. Nothing on the wire shows the drop, so text outside Latin-1 is lost without an error.
- **The size such a server's *caps* gave bounds each of the two on its own**: the Latin-1 bytes of the one (LF line ends, no NUL), the uncompressed bytes of the other (CRLF and the NUL). The *provide* is always the longer, so Latin-1 text just under the size goes as the Latin-1 message alone, which is a success. Where neither fits, nothing is sent and the host gets `CutTextError::TooLong`; a size of 0 refuses all text but the empty one. x11vnc gives 1 MiB and closes the connection at a longer ClientCutText (libvncserver 0.9.14, `rfbserver.c:2842`), so the Latin-1 message has to keep to the size although rfbproto defines it for *provide*. The refused text is kept and answers a later *request*, since rfbproto bounds only what is sent unasked.
- **The session's text is dropped once the server has its own**: at a *notify* that lists text, a Latin-1 ServerCutText, or a *provide* nobody asked for, one too long to take included. A *provide* that answers a *request* does not drop it, because the *notify* before it already did, and text the host sent since then is newer. Dropping it there would leave the server's next *request* unanswered and the paste waiting.
- **Requests that arrive in the same bytes get one *provide***. A *request* is 12 bytes and its answer can be megabytes, so a hostile server could otherwise make the client queue gigabytes.
- **The wire form of text** has CRLF line ends and a terminating NUL, both counted in its size. Exactly one trailing NUL is removed; invalid UTF-8 becomes U+FFFD.
- **Each *provide* is its own zlib stream**, ended by a sync flush. libvncserver 0.9.14 closes the connection at a finished stream ("zlib inflation error"); TigerVNC sends and takes unfinished ones. Incoming streams are read only as far as the text, so either ending is accepted, and what follows the text is not checked.
- **Two limits.** `max_cut_text_length` bounds the size inside the stream, checked before anything of that size is allocated. The message on the wire may be twice that and 1 KiB: a deflate literal costs at most 9 bits in a fixed block, and a stored block costs 5 bytes, so only a server that cuts its stream into blocks of a few bytes goes past it. A longer message is not buffered: framing returns its flags and the count of bytes to drop (`Framed::OversizedExtendedCutText`), which keeps `ServerMessageReader` free of partly read messages. Over either limit the session reports `Event::CutTextTooLong` and goes on. Neither bounds what several messages add up to before the host takes them (`framebuffer-updates.md`, "When a rectangle is decoded").
- **A message that names no action, two actions or an unknown one ends the session** (*caps* may be combined with others). The spec forbids it, and TigerVNC and noVNC end the session there too. A message over the wire limit is skipped without this check.

The tokio adapter's `next_event` now writes answers, so a cancelled call can stop in the middle of one. The session owns the unsent bytes, and `AsyncWriteExt::write_all_buf` removes from them only what the stream took (its "Cancel safety" section), so the next call on the connection goes on from there, and `into_parts` keeps them.

### Turning the clipboard off

`ClientConfig::clipboard` is on by default, and `ClientSession::set_clipboard` changes it at any time (#50). Off, the session sends no clipboard message and reports no clipboard event, whatever the server sends; `send_cut_text` fails with `CutTextError::ClipboardOff`.

- **When the extension is offered.** Off when SetEncodings first goes out, it is not in the list. Turning the clipboard on sends the list with it. Once listed it stays in every later list of the session, also after the clipboard is turned off. TigerVNC sends the whole text in Latin-1 to a client that does not list it, and only a 12-byte *notify* to one that does and gave size 0 in its *caps*.
- **Taking the extension out of the list and still answering the server costs the picture.** QEMU reads each SetEncodings anew and closes the connection at an extended message where the last list lacks the extension. Measured on QEMU 9.1.2, ten full requests each: 0 updates with pixels in that case in one run and 1 in another, and `extended clipboard message while disabled` in QEMU's log; all 10 where the extension was listed and nothing answered, listed again and answered, listed later, or never listed and Latin-1 text sent. The session itself got every update with the clipboard off from the start, turned off and on again, and with the JPEG quality changed in between (`lossy=on`). Only the session therefore sends the list (`framebuffer-updates.md`, "What the session sends by itself").
- **Each SetEncodings with the extension brings new *caps***, as rfbproto demands. Read in the source of TigerVNC 1.13.1, libvncserver 0.9.14, QEMU 9.1.2 and neatvnc. They are answered while the clipboard is on.
- **What the server says while the clipboard is off still counts.** Its *caps* are kept, so text sent right after turning on goes the way the server takes it. Its own new text makes the host's older one outdated, so that one no longer answers a *request*. A *provide* on its way is taken off the requests the session waits for, and not inflated, so a corrupt one does not end the session.
- **What waits is dropped when the clipboard goes off**: text given during the login, an answer behind a fence, events the host has not taken. A fence that waited for those events no longer does. Text the server was not told of yet is forgotten with its message, so it does not go out after the clipboard is on again either. What `poll_transmit` has given out, or the Tokio driver has begun to write, is on its way and goes out.
- **Nothing is caught up on when it goes on again.** Text the server announced meanwhile is not asked for, since the person had the clipboard off when it was copied. Text the server was told of before still answers a *request*, because the server may still hold the *notify* for it.
- **The server is not told that the clipboard is off**, so a program on it that pastes the host's text waits as it does with a host that stopped reading events.
- **A session turned off before it answered the first *caps*** has given no size, and rfbproto then has the server assume 20 MiB of text unasked. The session takes such text off the wire and drops it.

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
