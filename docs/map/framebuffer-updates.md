# Framebuffer updates

How a client session turns the server's messages after ServerInit into pixels. Framing: `justvnc_proto::server_message::ServerMessageReader`. Decoding: `justvnc_decode::Decoder`, and `justvnc_decode::cursor` for the cursor's shape. Events and the full-screen copy: `justvnc_client::{ClientSession, Framebuffer}`. Framing and decoding are separate on purpose (ADR-0004).

## What the session sends by itself

Right after ServerInit, before the host can ask for anything: SetPixelFormat, when `ClientConfig::pixel_format` is set, then SetEncodings. SetPixelFormat goes first because the colour map and pixel layout must be settled before any update is requested (RFC 6143 §7.5.1). FramebufferUpdateRequest is never sent automatically; the host calls `request_update`. The pixel format cannot be changed later in a session: updates already in flight would arrive in the old format, and nothing in the protocol marks where the new one starts.

SetEncodings names, in this order:

1. DesktopSize, LastRect, Fence and ContinuousUpdates, always. The session handles all four by itself, so they are not a choice, and a desktop resize is reported whatever was chosen. Offering the last two starts nothing (see "Continuous updates"). Extended Clipboard stands after LastRect, when `ClientConfig::clipboard` is on, which it is by default (see "Turning the clipboard off" in `input-and-clipboard.md`).
2. ExtendedDesktopSize, when `ClientConfig::desktop_size_requests` is on, which it is not by default (see "Asking for a desktop size").
3. QEMU Extended Key Event, when `ClientConfig::key_positions` is on, which it is not by default (see "Key positions" in `input-and-clipboard.md`).
4. Cursor With Alpha and Cursor, when `ClientConfig::cursor` is on, which it is by default (see "The cursor").
5. `ClientConfig::encodings`, in the host's order. The default is CopyRect, Tight, ZRLE, Raw. An empty list is allowed; the server then answers in Raw.
6. One JPEG quality level, with the `jpeg` feature, when `ClientConfig::jpeg_quality` is set and the list holds Tight. The level belongs to Tight, so it is not sent without it.

Two calls send the list again during the session: `ClientSession::set_clipboard`, when it turns the clipboard on, and `ClientSession::set_jpeg_quality`, when the new level changes the list. There is none for the other encodings (maintainer's call, #50). The session builds the list each time, so that a host does not send one of its own and leave out what the session goes on using. Sending it again starts nothing twice: TigerVNC 1.13.1 sends its first fence and EndOfContinuousUpdates, and neatvnc its EndOfContinuousUpdates, only for the first list that names them (read in their source). With `key_positions` on, QEMU 9.1.2 answers each list, without a request, with an update that holds its QEMU Extended Key Event rectangle and no pixels. The picture follows as the answer to the host's own request.

From then on the session also answers the server's Extended Clipboard messages, unless the clipboard is off (see `input-and-clipboard.md`), and its fences (see "Continuous updates") without the host asking.

An encoding the session learns to decode later needs a value in `Encoding` and a place in the default list, or no server will send it by default.

## What a server does with the list

The list is a request. RFC 6143 §7.5.2 and rfbproto call its order a hint the server may ignore, and let a server send Raw even when it was not listed. The session therefore decodes every encoding it knows, listed or not.

TigerVNC 1.13.1 shows how little the order can mean. It takes the first listed encoding it has an encoder for as preferred, which skips CopyRect (`SConnection::setEncodings`). Raw as the preferred one means "nothing chosen yet" to `EncodeManager::prepareEncoders`, which then picks ZRLE or Tight if either is listed anywhere. Bytes received for one full 1024x768 `-retro` frame, handshake included, with the `jpeg` feature off:

| `encodings` | Bytes |
|---|---|
| Raw | 3145978 |
| none | 3145978 |
| Raw, CopyRect | 3145978 |
| Raw, ZRLE | 1095 |
| Raw, Tight | 2430 |
| Raw, CopyRect, Tight, ZRLE | 1095 |
| ZRLE | 1095 |
| CopyRect, Tight, ZRLE, Raw (the default) | 2430 |

So a host that wants Raw pixels from TigerVNC, to spend bandwidth instead of CPU, leaves ZRLE and Tight out; putting Raw first is not enough. CopyRect can stay, since it carries no pixels and spares sending a moved window again. With ZRLE alone, TigerVNC uses ZRLE for every rectangle.

## Rules taken from the specs

- **Raw** is `width * height * bytes-per-pixel` bytes, rows top to bottom (RFC 6143 §7.7.1). Every client must accept it even when it did not ask for it.
- **CopyRect** (1) carries only a source position (`src-x`, `src-y`, 4 bytes; RFC 6143 §7.7.2). It is framed straight to `Event::Copy` without going through the decoder, because it has no pixels. Both the destination and the source must lie inside the framebuffer. A full (non-incremental) update never uses it (§7.5.3). Servers should not copy from pixels updated earlier in the same update, so applying rectangles in order is enough.
- **Copying an overlapping area.** Source and destination can overlap, e.g. a window dragged a few pixels. `Framebuffer::copy` reads the source as it was before the copy. Rows run bottom-up when the copy moves down and top-down otherwise, so no source row is overwritten before it is read. Within a row, `copy_within` handles the overlap.
- **ZRLE** (16) is a U32 length and that many bytes of zlib data (RFC 6143 §7.7.6). Framing reads the length and nothing else, so `justvnc-proxy` never inflates. Decoding (`justvnc_decode`'s `zrle.rs`) keeps **one zlib stream for the whole connection**: every rectangle continues the previous one's dictionary, so rectangles must be decoded strictly in order, and a decoder is never reset between them. The inflated data is 64x64 tiles, each starting with a subencoding: 0 raw, 1 solid, 2–16 packed palette (1/2/4-bit indices, most significant bit first, rows padded to a byte), 128 plain RLE, 130–255 palette RLE. 127 and 129 (palette reuse) are TRLE-only and refused. A run length is one more than the sum of its bytes, ending at the first byte that is not 255.
- **CPIXEL.** A ZRLE pixel is 3 bytes when the format is true colour, 32 bpp, depth 24 or less, and the colour bits fit the low 3 bytes (every `max << shift` < 2^24) or the high 3 bytes (every shift > 7) (§7.7.5). The RFC does not say *which* 3 of the 4 wire bytes are sent. libvncserver's encoder (`src/libvncserver/zrle.c`) sends the first three when the colour is in the low bytes of a little-endian pixel or the high bytes of a big-endian one, and the last three otherwise. The decoder follows that. The bytes outside the colour bits come back as 0.
- **Tight** (7), from rfbproto ("Tight Encoding"; RFC 6143 does not cover it). A compression-control byte comes first. Its low 4 bits reset zlib streams 0–3, and they must be honoured even on fill and JPEG rectangles. The high 4 bits pick fill (0x8: one TPIXEL), JPEG (0x9: compact length + JFIF) or basic compression (high bit clear: stream in bits 5–4, filter-id byte if bit 6). Basic data is filtered — copy, palette (count−1 byte, TPIXELs, then 1-bit indices for 2 colours with rows padded to a byte, else 1 byte per pixel), or gradient (16 and 32 bpp only). Then it is sent as is when it is under 12 bytes, otherwise as a compact length (1–3 bytes, 7/7/8 bits) and zlib data. **Every size needed to frame a Tight rectangle lies outside the zlib data**, so framing never inflates (checked against rfbproto for #8, as ADR-0004 assumes). 0xA/0xE (basic without zlib) need a pseudo-encoding the session never offers and are refused. So is a rectangle wider than 2048, except a fill ("Tight fills wider than 2048", below). JPEG is framed always and decoded only with the `jpeg` feature (see below).
- **JPEG** (#9) sits behind a `jpeg` feature, on `justvnc-decode` (zune-jpeg, pure Rust) and on `justvnc-client`, which forwards it. The quality level the session offers (when: "What the session sends by itself") is 8 by default (the maintainer's call, TigerVNC Viewer's default) and is sent as -32 + level. rfbproto says a server uses no JpegCompression until one is offered. A JPEG rectangle that comes anyway is decoded with the feature, and refused as `Unsupported` without it. A JPEG rectangle must be 16 or 32 bpp true colour and exactly the rectangle's size. The decoder caps the image at the rectangle's size before decoding, so a lying header allocates nothing. Its red, green and blue are scaled into the session's format.
- **TPIXEL** is 3 bytes **in red, green, blue order** when the format is true colour, 32 bpp, depth 24 and 8 bits per component. That order ignores the pixel format's byte order; otherwise a TPIXEL is a whole pixel. It is not ZRLE's CPIXEL, whose 3 bytes are a slice of the wire pixel.
- **Gradient** predicts each colour component as left + above − above-left, clamped to the component's range, with pixels outside the rectangle taken as 0. The sent value is the difference, wrapped to the component's range. For 3-byte TPIXELs the components are the bytes; for other formats they are extracted with the format's shifts and maxes. Colour-mapped pixels have no components, so the decoder refuses the filter on them, as it does JPEG. A client session never gets that far, since it refuses a colour-mapped server, but a replayed Recording does: the `record_replay` fuzz target found a shift of 57 in such a format panicking there.
- **LastRect** (-224): a client that offered it stops reading an update at a LastRect rectangle, whatever the count said, and a count of 0xFFFF means "until the LastRect" (rfbproto). `ServerMessageReader::with_last_rect` turns this on; without it, 0xFFFF is an ordinary count of 65535. A Proxy has to decide per Viewer. With LastRect, `max_rectangles_per_update` is checked as rectangles arrive, not against the header.
- **The default encoding order** is the maintainer's call (#8): Tight before ZRLE, as TightVNC Viewer orders them. That makes Tight what TigerVNC sends the CI frame test that keeps the default; a second one asks for ZRLE alone (#36).
- **DesktopSize** (-223) is a rectangle with no data. Its x and y are ignored; width and height are the new size. The RFC asks clients to keep the top-left part of the old framebuffer, which `Framebuffer` does.
- **QEMU Extended Key Event** (-258) is a rectangle with no data. It says that the server takes the positions of keys (`input-and-clipboard.md`, "Key positions"). Its position and size mean nothing and are not checked: QEMU puts the desktop's size there and TigerVNC 1.13.1 zeros, ahead of the pixels of the session's first update. Framing accepts it only where it was offered (`ServerMessageReader::with_qemu_extended_key_event`), as with LastRect and the cursor. An update that holds it alone is still reported as complete: TigerVNC can answer an incremental request with nothing else, and a host that waits for the end of an update to ask for the next would otherwise stop.
- **Other server messages** can arrive between updates. Bell and ServerCutText are framed and reported (see `input-and-clipboard.md`). SetColourMapEntries (1), and any other type, stops framing with `UnsupportedMessage` instead of being skipped: each message has its own length, and skipping a byte count the reader does not know desynchronises everything after it.
- **Colour-mapped formats** are refused (`UnsupportedPixelFormat`), whether configured or the server's own. They need SetColourMapEntries, which is not handled.
- **Invalid formats** are refused the same way. `PixelFormat::is_valid` holds rfbproto's rules: 8, 16 or 32 bits per pixel, depth no larger, each max one less than a power of two, and each colour inside the pixel once shifted. The last is not spelled out in rfbproto; it follows from "shift right by red-shift, AND with red-max". A server's ServerInit is untrusted, and the `client_session` fuzz target found that a blue-shift of 38 in a 32-bit pixel made Tight's TPIXEL conversion panic on shift overflow (`fuzz-tight-blue-shift-38.server.bin`). `Decoder::decode` checks the same rule, so a caller who uses the decoder without the session gets `Unsupported` instead of a panic. Depth is not checked against the sum of the max bits, since rfbproto notes servers that send depth equal to bits-per-pixel.

## When an update starts

`Event::UpdateStarted` says that a FramebufferUpdate has started to arrive. The session reports it once for each update, as soon as the 4 bytes of its header are there and before its first rectangle, always and with no setting (maintainer's call, #51). No other message brings it.

It is for a host that picks a JPEG quality by itself from how long an update takes to arrive. Before #51 the session reported nothing until the first whole rectangle was there, so such a host counted from the first bytes after its request, and those can be a fence, which the session answers without telling it. The wait for the picture then counted as transfer. Against a stand-in server that sent a fence and then a 104 KB picture 60, 100 or 300 ms later, one host went from level 8 to 6 in 8 of 8 runs, and stayed at 8 where Fence was not offered (#51).

- **Only the client session has the header framed by itself** (`ServerMessageReader::with_update_start`). Without that the header belongs to the first rectangle's piece. The Proxy forwards whole pieces and a Recording keeps an entry for each (`recording-sessions.md`), so neither turns it on.
- **A refused header reports no start**: the count is checked first. An update of no rectangles has a start and an end.
- **A pixel format or LastRect given between the header and the first rectangle waits for the next message**, as it does anywhere inside an update.
- **It is an event like the others**, so the answer to a later fence waits until the host has taken it too ("Continuous updates").
- **It carries no time**, since the session has no clock (ADR-0001). The event's own documentation says how a host places it in time. The Tokio driver reads only when no event waits, so it gives the start before it reads on.

TigerVNC's viewer does the same: `CMsgReader::readFramebufferUpdate` calls `framebufferUpdateStart` once the header is read, and `CConn` notes the time and its place in the stream there (`79a35c5`).

## When a rectangle is decoded

**A rectangle waits as the server sent it, and is decoded when the host takes its event** (`ClientSession::poll_event`, `event_queue.rs` in `justvnc-client`; maintainer's call, #53). Before that, `receive` decoded every rectangle it completed and queued the pixels. What a server sends is small and the pixels are not, and `Limits` bounds one rectangle, not their sum. Now the queue grows with the bytes received, and the session makes one rectangle's pixels at a time, which the host then owns. What a host keeps of the events it has taken is its own.

What one `receive` of 64 KB, the most the Tokio driver reads at once, left allocated before the host took an event:

| Rectangles | Screen | Decoded in `receive` | Decoded when taken |
|---|---|---|---|
| 4095 Tight fills, 8192 wide | 8192x4 | 537 MB | 0.80 MB |
| 4095 Tight fills, 2048 wide | 2048x4 | 134 MB | 0.80 MB |
| 1872 of ZRLE solid tiles | 2048x64 | 981 MB | 0.33 MB |

Measured on 64-bit Windows, 2026-12-28, with an allocator that counts; the last column again on 2026-12-29, when an update's start became an event (#51). That event is the 4097th of the fills' updates and doubles their queue, which held 0.47 MB before. While the queue grew it held up to 1.2 MB. `tests/memory.rs` in `justvnc-client` repeats the three cases. The work is spread out too. In one run of a release build, `receive` took under 1 ms for the ZRLE rectangles, and decoding them 1.0 s in all, at most 3.4 ms for one event.

- **An event has a fixed cost in the queue**, 80 bytes, however short its message is. The queue doubles as it grows. The worst case found is 64 KB of Bells, one byte each: 5.4 MB, and 8.1 MB while the queue grew. That was so before too.
- **Cursors and clipboard text are still decoded in `receive`.** A cursor's image is at most four times its data. Text is compressed, so it is not bounded that way: 62 Extended Clipboard messages of 1 MiB of text each fit 64 KB, and left 65 MB in the queue. Each is within `max_cut_text_length`; nothing bounds their sum.
- **No limit on the queue** (maintainer's call, #53). TigerVNC's viewer lets at most 8 rectangles wait for its decoders (`common/rfb/DecodeManager.cxx`). A limit here could end a session with an honest server.
- **The order stays the server's**, which the zlib streams of ZRLE and Tight need. Each waiting rectangle carries the pixel format it was framed with.
- **A rectangle that cannot be decoded shows in `poll_event`**, so that call returns a `Result` ("After an error", below). It does not count as an event taken, and what waits behind it is dropped, so no fence behind it is ever answered.

## Tight fills wider than 2048

rfbproto says "the width of any Tight-encoded rectangle cannot exceed 2048 pixels". The framing takes a wider fill all the same, because TigerVNC sends them: refusing them ended 12 of 12 sessions with TigerVNC 1.13.1 at 3840x2160 that showed a small photo on black (#52). To a client that offers LastRect, as the session does, it sends a wide area of one colour as one fill. A black 3840x2160 screen came as a single fill of that size. The basic rectangles measured there were at most 2048 wide, and no JPEG rectangle came. Without LastRect no rectangle was wider than 2048.

TigerVNC cuts its fills at 2048 since 1.16.0 (`EncodeManager.cxx`; 1.15.90 does not). Its viewer still takes a wider fill, for the servers before that, and refuses every other method above 2048 (`TightDecoder.cxx` at `79a35c5`). noVNC's decoder has no width check (`core/decoders/tight.js` at `20549ae`).

**Every other method is still refused above 2048** (maintainer's call, #52). No server has been seen to send one, and their data grows with the width, while a fill is one TPIXEL whatever its size. Which method a rectangle uses is in its compression-control byte, so a wide rectangle is neither taken nor refused before that byte is there.

What a fill decodes to is width times height pixels, so its size has to be bounded by something other than its data:

- It lies inside the framebuffer, as every rectangle does. The client session holds the framebuffer to `Limits`, so with the defaults a fill decodes to at most 8192x8192 pixels, 256 MiB at 32 bits per pixel. A fill of 2048x8192, which was always taken, is 64 MiB.
- The Proxy and `Replay` do not check the size in ServerInit against `Limits`. A fill wider than 2048 is therefore checked against `max_framebuffer_width` and `max_framebuffer_height` itself. Without that, a Recording that claims a 65535x65535 desktop could make `Replay` allocate 17 GB for one fill of 16 bytes. A fill up to 2048 wide is not checked, so what was framed before still is.

The Proxy decodes nothing. It passes a wide fill on to its Viewer, which may be one that keeps to rfbproto's 2048.

## Converting Tight's pixels

The JPEG path and the copy and gradient filters write their pixels into one buffer, reserved for the pixels already decoded. With a `Vec` for each pixel, as before #48, converting took longer than inflating the data or decoding the JPEG. Milliseconds for 1024x768 pixels, before and after, zlib included. Copy and gradient read a synthetic smooth ramp with two bits of noise, and the palette 64 colours taken from it, all compressed at level 1. Other content inflates in another time, so it gives other figures:

| | 32 bpp little-endian | 32 bpp big-endian | 16 bpp little-endian | 16 bpp big-endian |
|---|---|---|---|---|
| JPEG (48 times a recorded 256x64) | 87.0, 21.5 | 93.6, 21.5 | 79.8, 21.1 | 75.0, 19.0 |
| copy | 85.0, 20.2 | 90.6, 18.1 | 62.5, 11.9 | 73.8, 10.9 |
| gradient | 98.6, 32.2 | 100.2, 31.0 | 83.9, 31.4 | 91.3, 30.0 |
| 64-colour palette, not changed | 11.0, 11.2 | 9.7, 10.7 | 11.5, 9.2 | 10.3, 8.9 |

Release build, Windows 11, 2026-12-28. The two builds ran in turn, five times each; a figure is the median of the five runs, each itself a median of 11. Other work was on the machine, and a path's slowest run took up to a little over twice its fastest, so the figures compare only with each other. The palette filter and ZRLE's raw tiles make no allocation for each pixel. The pixels were equal by hash in all four formats.

## The cursor

A server draws the pointer into the framebuffer, where it trails behind the mouse by a round trip and an update, until the client says it draws the cursor itself. The session offers two pseudo-encodings for that (rfbproto), and both end in the same `Event::Cursor`: an image with its hotspot, or no cursor. On by default is the maintainer's call (#19). A host that does not draw a cursor, such as one that saves the screen, turns `ClientConfig::cursor` off, or the pointer is missing from its picture.

- **Cursor** (-239) is pixels in the session's format, then a bitmask with rows padded to a byte, most significant bit leftmost. A pixel whose bit is 0 comes out as four zero bytes, whatever its colour. The others' colours become 8 bits each, scaled as the server role scales them (`justvnc_proto::scale_colour`, `serving-a-viewer.md`, "Pixel format").
- **Cursor With Alpha** (-314) is an S32 encoding, then pixels that are always red, green, blue, alpha in 8 bits each, with alpha multiplied into the colours. The session divides it out, because window systems differ in which of the two they take and straight alpha keeps the colours. A colour above its alpha, which no multiplying gives, ends at 255.
- **Only Raw is accepted inside Cursor With Alpha.** rfbproto lets a server use any encoding the client offered, sharing the zlib streams of ordinary rectangles. TigerVNC 1.13.1 and QEMU always write Raw. Another encoding ends the session with `UnsupportedEncoding` naming it.
- **Both are offered** because TigerVNC turns partial alpha into a dithered mask for Cursor (`Cursor::getMask`). It sends Cursor With Alpha to a client that offers both (`SMsgWriter::writePseudoRects`), and so does QEMU (`vnc_cursor_define`). x11vnc 0.9.16 and Xtightvnc 1.3.10 send Cursor.
- **The rectangle's position is the hotspot**, so it is not checked against the framebuffer. One outside the image is moved to the nearest pixel inside it, so that a host can hand the event to a window system as it is.
- **Zero width or height means no cursor.** It is not an error, and often the server is drawing the pointer itself for now. TigerVNC does that (`VNCSConnectionST::needRenderedCursor`) while the pointer is somewhere other than where this client last put it and the client's last PointerEvent was in an earlier second (`time(0)`). That holds from the start until the client's first PointerEvent, so its first update brings an empty cursor.
- **Framing accepts the two only where they were offered** (`ServerMessageReader::with_cursor`), as with LastRect. The Proxy and Recordings do not turn it on (#44).

Not checked: QEMU writes its cursor's 32-bit words as they lie in memory, which on a little-endian host reads as blue, green, red, alpha instead of the order rfbproto gives. That is from its source; no QEMU server was at hand.

## Asking for a desktop size

A host can ask the server to make its desktop as large as the Viewer's window (`ClientSession::request_desktop_size`). The session offers ExtendedDesktopSize (-308) for it, and the request is a SetDesktopSize message (251), both from rfbproto. What the session knows between the two is in `justvnc-client`'s `desktop_size.rs`.

- **Off by default** is the maintainer's call (#20). With the pseudo-encoding offered, TigerVNC 1.13.1 answers every full update request with an update that holds the size and no pixels, three times in a row when asked three times, and the picture comes with the next incremental request. A host that saves the answer to one full request would save a black picture. x11vnc 0.9.16 sends the size first too, and then the pixels in a second update.
- **The first rectangle says that the server knows the request** (`Event::ServerTakesDesktopSize`), not that it allows one. rfbproto forbids SetDesktopSize before it, so the session refuses to send one. Xtightvnc 1.3.10 never sends the rectangle.
- **The rectangle's position is not a position.** Its x is the reason and its y the status. The status counts only where the reason is 1, which stands for this client's own request; any other reason, an unknown one too, is a change by the server.
- **An answer is reported only while a request waits for one.** rfbproto has the server send one rectangle for every SetDesktopSize, in order and never merged, so the session counts the requests it sent and each rectangle with reason 1 takes one off. With none waiting, reason 1 is a change by the server too: with status 0 its size and screens are applied, and with another status it says only that the server knows the request. The case is UltraVNC: it puts `m_virtualDisplaySupported`, 0 or 1, where the reason goes, and sends the rectangle once a connection, before the session can have asked (`vncClient::SendUpdate` in `winvnc/vncclient.cpp` at `2b72d127`). Reported as an answer, it would tell a host that a request it never made was done.
- **A server may never answer.** rfbproto says that it must, but the same UltraVNC source takes a SetDesktopSize and sends no answer to it. The session has no clock, so the documentation tells a host not to wait for one.
- **With reason 1 and a status other than 0 the size and the screens are undefined**, so framing leaves them out (`Framed::DesktopSizeNotSet`) and they are not checked against the limits. TigerVNC's refusals carry the current size.
- **A size is reported only where it differs from the current one.** TigerVNC sends the size again with every full update, and three or four rectangles with reason 0 before the one that answers the request, all in one update (its `VNCServerST::setDesktopSize` calls the extra ones unnecessary). rfbproto lets a client drop its picture only for a size that differs. The reader holds the current size, for its checks of every rectangle, so it is the reader that compares: `Framed::ExtendedDesktopSize` carries `resized`.
- **A request is one screen as large as the desktop**, with the id and flags of the first screen the server last described, which rfbproto asks a client to keep, or 0 and 0 where it described none. Other screens the server had go, as with TigerVNC Viewer in a window (`DesktopWindow::remoteResize`). Layouts of several screens are #45.
- **A size over the session's own framebuffer limits is not asked for**: the server's yes would end the session.
- **The answer comes only in an update.** TigerVNC sends nothing until an update is requested. The host keeps an incremental request outstanding, and reacts to a new size with an incremental one: rfbproto warns that a full one loops, since the server answers it with the size again.
- **Refusals seen.** TigerVNC with `-AcceptSetDesktopSize=0` and x11vnc answer "prohibited" (1) to everything. TigerVNC answers it to a side over 16384 too, and "invalid layout" (3) to a layout with no screens, one that reaches outside the framebuffer, 0x0, and a size its X server does not take: at 64x32 it refused 48x24. That last refusal turns the screen off first (`ResizeScreen` in `unix/common/randr.cxx`), and the server then describes a stand-in screen with id 0, so a refusal can come after rectangles that change the screen's id.
- **Framing accepts the rectangle only where it was offered** (`ServerMessageReader::with_extended_desktop_size`), as with LastRect and the cursor. The Proxy and Recordings do not turn it on (#45).

The example Viewer asks once its window has kept one size for 0.5 s, TigerVNC Viewer's delay, since dragging an edge changes the size many times a second. A minimised window, which Windows gives the size 0x0, does not count as a new size, so restoring it asks for nothing. The Viewer draws no frame for an update without pixels, so the old picture stays until the new one is there.

Not run: QEMU and UltraVNC. QEMU's source (`ui/vnc.c`) answers "forwarded" (4), or 3 where the guest's display cannot be told of a size. UltraVNC's is described above.

## Continuous updates

A host that asks for each update gets at most one per round trip, whatever the bandwidth. With rfbproto's ContinuousUpdates (-313) the server sends updates as the screen changes, and paces itself with Fence (-312): it sends a fence, and the time until the answer tells it how far behind the client is. What the session knows of the first is in `justvnc-client`'s `continuous_updates.rs`, and the answers that wait are in `fence.rs`.

Updates per second from TigerVNC 1.13.1 in the interop container, 1024x768, Raw only, through a relay that adds delay and does not limit the rate, 5 s a case, one run each (#47, a Python client):

| | 0 ms round trip | 100 ms | 200 ms |
|---|---|---|---|
| a 48x48 window moving, next update asked for at the end of each | 62.5 | 9.3 | 4.8 |
| the same, asked for at the start of each | 62.5 | 9.2 | 4.6 |
| the same, continuous updates | 62.5 | 62.5 | 57.8 |
| an 800x600 window moving, asked for at the end | 43.3 | 8.1 | 4.1 |
| the same, continuous updates | 37.5 | 13.1 | 5.8 |

The Tokio driver, measured the same way through a relay of its own, went from 6.0 to 63.2 updates per second at 100 ms for the small window, and from 6.0 to 12.8 for the large one. That relay held even the 0 ms case to 15.8 when each update was asked for, so its figures compare only with each other.

- **The host turns them on** (maintainer's call, #47), since only it knows the area and whether it wants every change. The server's first EndOfContinuousUpdates says that it has the extension (`Event::ServerHasContinuousUpdates`); rfbproto forbids EnableContinuousUpdates before that, so the session refuses to send it. Each later one is their end (`Event::ContinuousUpdatesEnded`). Where the host turned them off and on again before the server's answer came, the event answers the turning off, and they are still on. A host that never turns them on goes on asking for each update.
- **The area is the host's**, so the session does not follow a desktop resize. The host turns them on again for the new area; rfbproto has the new one replace the old.
- **While they are on, a server ignores incremental requests** and answers full ones (rfbproto). After their end nothing comes until the host asks.
- **A fence is answered once the host has taken every event reported before it** (maintainer's call, #47). That slows the server when the host falls behind. With an 800x600 window moving and the client stalled for 4 s, TigerVNC sent 196 updates (369 MB) where fences were answered at once, 3 (5.9 MB) where the answers were held, and 4 (8.6 MB) where the client stopped reading. A session fed for 4 s without an event being taken got 4 (7.9 MB). The cost: a slow host looks to the server like a slow link, and gets less. This holds without continuous updates too, because TigerVNC sends fences to every client that offers them.
- **The answer is made when the last event before the fence is taken**, not when the host asks for one more, so with no event left no answer waits. The Tokio driver flushes before it takes an event and reads only when there is none, so it never reads with an answer unsent, which would leave a server that waits for the answer and a client that waits for the server.
- **What the session answers by itself after a fence with BlockAfter goes out after the fence's answer.** The session reads ahead of the host, and a clipboard answer would otherwise overtake it, which BlockAfter forbids. After any other fence the clipboard answer goes out at once, which rfbproto allows. Held back, an answer with the host's old text could follow the notice of a newer text the host gave meanwhile, and TigerVNC would then paste the old one (read in `SConnection.cxx`, not run). That can still happen after a fence with BlockAfter, which TigerVNC does not send: its fences have Request, with or without BlockBefore (`VNCSConnectionST.cxx`). The host's own messages are never held, or a Ctrl+V sent right after a text would overtake it.
- **The answer keeps the payload, and BlockBefore and BlockAfter of the flags**, which this order satisfies. The rest are cleared, as rfbproto asks for flags a client does not support. SyncNext among them: the session does not make the message after a fence atomic. A fence without Request answers one of the client's, which it never sends, and is ignored.
- **Waiting answers are bounded by what the host feeds the session** without taking events, as the events are: a fence of 9 bytes or more gives an answer as long as itself. The Tokio driver reads at most 64 KiB, and not again before every event is taken and every answer written.
- **Framing accepts the two messages only where they were offered** (`ServerMessageReader::with_fence` and `with_continuous_updates`), as with LastRect and the cursor. The Proxy takes both pseudo-encodings out of the Viewer's SetEncodings, so neither it nor a Recording sees them, and a session through a Proxy asks for each update.

Who has it, read in their source on 2026-12-28: TigerVNC (`79a35c5`), which refuses ContinuousUpdates to a client without Fence, and neatvnc (`851a569`), used by wayvnc. Not found in QEMU (`90f5102`), libvncserver (`583c971`) and x11vnc (`e2b726a`). Not checked: RealVNC, UltraVNC, TightVNC and macOS Screen Sharing. TigerVNC's viewer and noVNC turn it on when the server announces it.

Asking for the next update when one starts, as TigerVNC's viewer does (`framebufferUpdateStart` in `CConnection.cxx`), gained nothing above, where the rate was not limited. On a slow link it could save the transfer time: not measured.

The example Viewer turns continuous updates on where the server has them, again after a resize, and asks for each update elsewhere. It keeps only the newest picture its window has not taken yet. Its connection takes events whether or not the window draws, so the fences are answered and the server is not slowed: with the window's thread stopped for 8 s at 1024x768, a queue of every picture grew the process from 12 MB to 1565 MB, and with only the newest it stayed under 16 MB.

## Untrusted sizes

Everything is checked before the bytes it announces are waited for:

- the framebuffer size from ServerInit, DesktopSize and ExtendedDesktopSize, against `max_framebuffer_width` / `max_framebuffer_height`. The default of 8192 is vnc-rs's limit too.
- a Tight fill wider than 2048, against the same two limits, for the readers that do not check ServerInit ("Tight fills wider than 2048", above).
- the rectangle count, against `max_rectangles_per_update`. The default of 16384 is **not measured**: no real server's rectangle counts have been recorded. Revisit it once Hextile- or tile-based servers are recorded.
- every Raw, Tight and ZRLE rectangle, and both sides of every CopyRect, lies inside the current framebuffer.
- a fence's payload, against rfbproto's 64 bytes.
- a cursor's width and height, against `max_cursor_side`. The default of 256 is TigerVNC's `maxCursorSize`. Without it a 65535x65535 cursor would make the reader wait for 17 GB.
- the ZRLE length, against `max_compressed_length` (default 64 MiB, vnc-rs's figure).
- what one ZRLE rectangle inflates to. Inflating stops with `Corrupt` past the most a valid rectangle can need: every tile a 127-colour palette, and then every pixel either a raw CPIXEL or a one-pixel run (one CPIXEL and one length byte). A few compressed bytes can otherwise inflate to gigabytes. A run that goes past its tile, or a palette index outside the palette, is also `Corrupt`. Without this check, a single 65535x65535 rectangle would make the reader wait for 17 GB.
- on a 32-bit target, a limit raised near `u32::MAX` or a 65535x65535 Raw rectangle has an end past `usize::MAX`. Those ends are computed with saturating arithmetic, as in the handshake (`rfb-handshake.md`), so the reader waits instead of panicking or, without overflow checks, framing a wrapped length.

## After an error

A session that has returned an error keeps returning it, from `receive` and from `poll_event` alike. A refused pixel format shows why the error is stored: the handshake has finished, so the next `receive` would otherwise quietly succeed.

An error comes from one of two places. `receive` gives those of the handshake, of framing, and of a cursor or clipboard text that cannot be decoded. `poll_event` gives that of a rectangle that cannot be decoded. **Every event before the bad data still comes first** (#53): after `receive` has failed, `poll_event` gives what was queued before it, and then the error. Where a rectangle among those cannot be decoded either, `poll_event` returns the error `receive` gave, so that a session has one error.

The Tokio driver's `next_event` keeps to the same order: where one read brings both events and bad data, the events come first. They also come before a failed write: a server that sent a fence and closed may not take its answer, and that write error would otherwise hide the events and the error behind it. A server that sends bad data right behind ServerInit is therefore connected to, and the first `next_event` that finds no event before the bad data fails.

## Fixtures and the frame test

`tigervnc-3.8-none-retro-update` records TigerVNC 1.13.1 started with `GEOMETRY=48x24 XVNC_ARGS=-retro` answering a full update request. It arrives as five Raw rectangles. `-retro` draws a diagonal stipple: a pixel is white exactly when `x % 4 == [3, 1, 2, 0][y % 4]`. This rule was read from a probe written independently of justvnc. Because Cursor was not requested, Xvnc also draws its 16x16 X cursor into the framebuffer at the screen centre, so tests skip that square. The CI interop tests check the same rule on a 1024x768 frame: one with the default encodings, above the cursor, and one with ZRLE alone, everywhere but under the cursor. Events do not name the encoding a rectangle came in, so the ZRLE test counts the bytes it receives and requires fewer than the 3145728 that Raw pixels alone would take.

`tigervnc-3.8-none-copyrect` comes from `interop/record_updates.py` on TigerVNC at `GEOMETRY=120x80 XVNC_ARGS=-retro`. An `xlogo` window is opened at 40x40+8+8, then three updates are recorded: a full one, an incremental one after `xdotool ... windowmove 50 30`, and another full one. The incremental update holds four CopyRects and two Raw rectangles. Because a full update never uses CopyRect, the third update is the server's own picture of the result. It is the expected value for the first two applied in order, so nothing had to be computed by hand. `xlogo` is used because it is static; `xclock` redraws every second, and its two full updates would differ. The window does not overlap its old position, so overlap is covered by `Framebuffer` tests instead.

`x11vnc-3.8-none-zrle` holds two full ZRLE updates from x11vnc 0.9.16 at `GEOMETRY=256x128`, showing `interop/make_zrle_image.py`'s image with `xwud`. The image's 64x64 tiles are built to make an encoder reach for each subencoding. `interop/zrle_census.py` confirms the recording holds every one of them (raw 6, solid 2, packed palette 2, plain RLE 2, palette RLE 4) across one zlib stream. `x11vnc-3.8-none-zrle-reference-raw` is the same screen over a second connection that asked for Raw only. It is the expected value, compared on the colour bits only, because x11vnc's Raw pixels carry stray non-zero bytes outside them (40 of 32768 here) that 3-byte CPIXELs cannot carry. x11vnc is used rather than TigerVNC because TigerVNC 1.13.1's `ZRLEEncoder` picks one palette per rectangle and **never** sends plain RLE. The CI interop test that asks TigerVNC for ZRLE alone checks ZRLE live, but not plain RLE, which only this recording holds.

`xtightvnc-3.8-none-tight` comes from Xtightvnc 1.3.10 (Ubuntu `tightvncserver`, `interop/tightvnc`) at `GEOMETRY=512x128`. First comes a full update of `make_zrle_image.py`'s image. Then come three incremental ones, as `make_tight_images.py`'s windows (two colours, a few colours, noise) open beside it at x = 256, 320 and 384. `interop/tight_census.py` finds fill, copy (stream 0), gradient (stream 3), palette with 2 colours (stream 1) and with 5 and 64 colours (stream 2), plus three LastRect updates and one counted one. The expected value is the final screen over a Raw-only connection (`-reference-raw`), compared on colour bits. The windows do not overlap, so every rectangle shows in it. Xtightvnc is used because no other server here emits gradient: TigerVNC 1.13.1 and x11vnc 0.9.16 sent only copy and fill for the same image, and current libvncserver has no gradient code. None of the three servers ever set a reset bit, so resets are tested with hand-built streams in `justvnc-decode`. Xtightvnc offers two security types (None, Tight), which moves ServerInit by a byte compared to the other recordings.

`tigervnc-3.8-none-tight-jpeg` is TigerVNC 1.13.1 at `GEOMETRY=256x128`, showing `make_zrle_image.py`'s image, answering two full Tight updates with quality level 8 offered. Each holds two JPEG rectangles (256x64 and 192x64) and a fill. JPEG is lossy, so the Raw picture cannot be the expected value: against it the JPEG pixels differ by 1.5 to 2.6 on average and up to 28. The expected value is `.libjpeg.bin`, the same JFIF data decoded by Pillow's libjpeg (`interop/tight_jpeg_reference.py`). zune-jpeg was measured against it at max 2, mean 0.02, from IDCT and upsampling rounding. The test allows max 3, mean 0.1: an order of magnitude below the loss itself, so a real decoding error cannot pass.

`tigervnc-3.8-none-cursor` and `tigervnc-3.8-none-cursor-with-alpha` are TigerVNC 1.13.1 with `-retro` at 1024x768, offered Cursor alone and Cursor With Alpha alone, with ZRLE. Each holds three updates: a full one with an empty cursor, one after a PointerEvent with the X cursor (16x16, hotspot (7, 7), 176 opaque pixels), and one after `xdotool` moved the pointer, with an empty cursor again. The expected image in `tests/cursor.rs` was read from the bytes by a script apart from justvnc and is the same in both. Cursor alone is recorded because the session always offers both, so the CI interop test only ever sees TigerVNC's Cursor With Alpha. That cursor has no partly transparent pixels, so partial alpha is tested with hand-built bytes.

`tigervnc-3.8-none-extended-desktop-size` is TigerVNC 1.13.1 with `-retro` at 48x24, offered ExtendedDesktopSize with ZRLE. It is asked for 64x32 (done), 20000x600 (prohibited) and 48x24 (invalid layout, above). The recorder keeps the screen's id by itself, so its client bytes are the expected value for the session's requests. The CI interop test does the first two live at 1024x768, where TigerVNC takes the first size back, and puts it back even where the test fails, since the tests share one server.

The CI interop test of a wide fill gives TigerVNC a size of 3840x2160 and opens a 3000x1000 window of one colour, since `-retro`'s stipple alone brings no wide fill. It requires a rectangle wider than 2048, so it fails if a TigerVNC that cuts its fills takes the container's place.

The client bytes of these recordings carry the SetEncodings the session sent when they were recorded. `tigervnc-3.8-none-retro-update` was re-recorded when CopyRect joined the list, and its server bytes came out identical. Since ZRLE joined, tests cut SetEncodings out of recordings before comparing (`tests/common`), and `handshake.rs` alone pins the list. A server answers with any encoding the client offered, so a recording made with a shorter list stays a valid answer.
