# Framebuffer updates

How a client session turns the server's messages after ServerInit into pixels. Framing: `justvnc_proto::server_message::ServerMessageReader`. Decoding: `justvnc_decode::Decoder`. Events and the full-screen copy: `justvnc_client::{ClientSession, Framebuffer}`. Framing and decoding are separate on purpose (ADR-0004).

## What the session sends by itself

Right after ServerInit, before the host can ask for anything: SetPixelFormat, when `ClientConfig::pixel_format` is set, then SetEncodings. SetPixelFormat goes first because the colour map and pixel layout must be settled before any update is requested (RFC 6143 §7.5.1). FramebufferUpdateRequest is never sent automatically; the host calls `request_update`. The pixel format cannot be changed later in a session: updates already in flight would arrive in the old format, and nothing in the protocol marks where the new one starts.

SetEncodings names, in this order:

1. DesktopSize, LastRect and Extended Clipboard, always. The session handles all three by itself, so they are not a choice, and a desktop resize is reported whatever was chosen.
2. `ClientConfig::encodings`, in the host's order. The default is CopyRect, Tight, ZRLE, Raw. An empty list is allowed; the server then answers in Raw.
3. One JPEG quality level, with the `jpeg` feature, when `ClientConfig::jpeg_quality` is set and the list holds Tight. The level belongs to Tight, so it is not sent without it.

From then on the session also answers the server's Extended Clipboard messages without the host asking (see `input-and-clipboard.md`).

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
- **Tight** (7), from rfbproto ("Tight Encoding"; RFC 6143 does not cover it). A compression-control byte comes first. Its low 4 bits reset zlib streams 0–3, and they must be honoured even on fill and JPEG rectangles. The high 4 bits pick fill (0x8: one TPIXEL), JPEG (0x9: compact length + JFIF) or basic compression (high bit clear: stream in bits 5–4, filter-id byte if bit 6). Basic data is filtered — copy, palette (count−1 byte, TPIXELs, then 1-bit indices for 2 colours with rows padded to a byte, else 1 byte per pixel), or gradient (16 and 32 bpp only). Then it is sent as is when it is under 12 bytes, otherwise as a compact length (1–3 bytes, 7/7/8 bits) and zlib data. **Every size needed to frame a Tight rectangle lies outside the zlib data**, so framing never inflates (checked against rfbproto for #8, as ADR-0004 assumes). 0xA/0xE (basic without zlib) need a pseudo-encoding the session never offers and are refused, as is a rectangle wider than 2048. JPEG is framed always and decoded only with the `jpeg` feature (see below).
- **JPEG** (#9) sits behind a `jpeg` feature, on `justvnc-decode` (zune-jpeg, pure Rust) and on `justvnc-client`, which forwards it. The quality level the session offers (when: "What the session sends by itself") is 8 by default (the maintainer's call, TigerVNC Viewer's default) and is sent as -32 + level. rfbproto says a server uses no JpegCompression until one is offered. A JPEG rectangle that comes anyway is decoded with the feature, and refused as `Unsupported` without it. A JPEG rectangle must be 16 or 32 bpp true colour and exactly the rectangle's size. The decoder caps the image at the rectangle's size before decoding, so a lying header allocates nothing. Its red, green and blue are scaled into the session's format.
- **TPIXEL** is 3 bytes **in red, green, blue order** when the format is true colour, 32 bpp, depth 24 and 8 bits per component. That order ignores the pixel format's byte order; otherwise a TPIXEL is a whole pixel. It is not ZRLE's CPIXEL, whose 3 bytes are a slice of the wire pixel.
- **Gradient** predicts each colour component as left + above − above-left, clamped to the component's range, with pixels outside the rectangle taken as 0. The sent value is the difference, wrapped to the component's range. For 3-byte TPIXELs the components are the bytes; for other formats they are extracted with the format's shifts and maxes.
- **LastRect** (-224): a client that offered it stops reading an update at a LastRect rectangle, whatever the count said, and a count of 0xFFFF means "until the LastRect" (rfbproto). `ServerMessageReader::with_last_rect` turns this on; without it, 0xFFFF is an ordinary count of 65535. A Proxy has to decide per Viewer. With LastRect, `max_rectangles_per_update` is checked as rectangles arrive, not against the header.
- **The default encoding order** is the maintainer's call (#8): Tight before ZRLE, as TightVNC Viewer orders them. That makes Tight what TigerVNC sends the CI frame test that keeps the default; a second one asks for ZRLE alone (#36).
- **DesktopSize** (-223) is a rectangle with no data. Its x and y are ignored; width and height are the new size. The RFC asks clients to keep the top-left part of the old framebuffer, which `Framebuffer` does.
- **Other server messages** can arrive between updates. Bell and ServerCutText are framed and reported (see `input-and-clipboard.md`). SetColourMapEntries (1), and any other type, stops framing with `UnsupportedMessage` instead of being skipped: each message has its own length, and skipping a byte count the reader does not know desynchronises everything after it.
- **Colour-mapped formats** are refused (`UnsupportedPixelFormat`), whether configured or the server's own. They need SetColourMapEntries, which is not handled.
- **Invalid formats** are refused the same way. `PixelFormat::is_valid` holds rfbproto's rules: 8, 16 or 32 bits per pixel, depth no larger, each max one less than a power of two, and each colour inside the pixel once shifted. The last is not spelled out in rfbproto; it follows from "shift right by red-shift, AND with red-max". A server's ServerInit is untrusted, and the `client_session` fuzz target found that a blue-shift of 38 in a 32-bit pixel made Tight's TPIXEL conversion panic on shift overflow (`fuzz-tight-blue-shift-38.server.bin`). `Decoder::decode` checks the same rule, so a caller who uses the decoder without the session gets `Unsupported` instead of a panic. Depth is not checked against the sum of the max bits, since rfbproto notes servers that send depth equal to bits-per-pixel.

## Untrusted sizes

Everything is checked before the bytes it announces are waited for:

- the framebuffer size from ServerInit and from DesktopSize, against `max_framebuffer_width` / `max_framebuffer_height`. The default of 8192 is vnc-rs's limit too.
- the rectangle count, against `max_rectangles_per_update`. The default of 16384 is **not measured**: no real server's rectangle counts have been recorded. Revisit it once Hextile- or tile-based servers are recorded.
- every Raw and ZRLE rectangle, and both sides of every CopyRect, lies inside the current framebuffer.
- the ZRLE length, against `max_compressed_length` (default 64 MiB, vnc-rs's figure).
- what one ZRLE rectangle inflates to. Inflating stops with `Corrupt` past the most a valid rectangle can need: every tile a 127-colour palette, and then every pixel either a raw CPIXEL or a one-pixel run (one CPIXEL and one length byte). A few compressed bytes can otherwise inflate to gigabytes. A run that goes past its tile, or a palette index outside the palette, is also `Corrupt`. Without this check, a single 65535x65535 rectangle would make the reader wait for 17 GB.
- on a 32-bit target, a limit raised near `u32::MAX` or a 65535x65535 Raw rectangle has an end past `usize::MAX`. Those ends are computed with saturating arithmetic, as in the handshake (`rfb-handshake.md`), so the reader waits instead of panicking or, without overflow checks, framing a wrapped length.

## After an error

A session that has returned an error keeps returning it. In the message phase this would hold anyway, because the offending bytes stay buffered. The case that needs it is a refused pixel format: the handshake has finished, so without the stored error the next `receive` would quietly succeed.

## Fixtures and the frame test

`tigervnc-3.8-none-retro-update` records TigerVNC 1.13.1 started with `GEOMETRY=48x24 XVNC_ARGS=-retro` answering a full update request. It arrives as five Raw rectangles. `-retro` draws a diagonal stipple: a pixel is white exactly when `x % 4 == [3, 1, 2, 0][y % 4]`. This rule was read from a probe written independently of justvnc. Because Cursor was not requested, Xvnc also draws its 16x16 X cursor into the framebuffer at the screen centre, so tests skip that square. The CI interop tests check the same rule on a 1024x768 frame: one with the default encodings, above the cursor, and one with ZRLE alone, everywhere but under the cursor. Events do not name the encoding a rectangle came in, so the ZRLE test counts the bytes it receives and requires fewer than the 3145728 that Raw pixels alone would take.

`tigervnc-3.8-none-copyrect` comes from `interop/record_updates.py` on TigerVNC at `GEOMETRY=120x80 XVNC_ARGS=-retro`. An `xlogo` window is opened at 40x40+8+8, then three updates are recorded: a full one, an incremental one after `xdotool ... windowmove 50 30`, and another full one. The incremental update holds four CopyRects and two Raw rectangles. Because a full update never uses CopyRect, the third update is the server's own picture of the result. It is the expected value for the first two applied in order, so nothing had to be computed by hand. `xlogo` is used because it is static; `xclock` redraws every second, and its two full updates would differ. The window does not overlap its old position, so overlap is covered by `Framebuffer` tests instead.

`x11vnc-3.8-none-zrle` holds two full ZRLE updates from x11vnc 0.9.16 at `GEOMETRY=256x128`, showing `interop/make_zrle_image.py`'s image with `xwud`. The image's 64x64 tiles are built to make an encoder reach for each subencoding. `interop/zrle_census.py` confirms the recording holds every one of them (raw 6, solid 2, packed palette 2, plain RLE 2, palette RLE 4) across one zlib stream. `x11vnc-3.8-none-zrle-reference-raw` is the same screen over a second connection that asked for Raw only. It is the expected value, compared on the colour bits only, because x11vnc's Raw pixels carry stray non-zero bytes outside them (40 of 32768 here) that 3-byte CPIXELs cannot carry. x11vnc is used rather than TigerVNC because TigerVNC 1.13.1's `ZRLEEncoder` picks one palette per rectangle and **never** sends plain RLE. The CI interop test that asks TigerVNC for ZRLE alone checks ZRLE live, but not plain RLE, which only this recording holds.

`xtightvnc-3.8-none-tight` comes from Xtightvnc 1.3.10 (Ubuntu `tightvncserver`, `interop/tightvnc`) at `GEOMETRY=512x128`. First comes a full update of `make_zrle_image.py`'s image. Then come three incremental ones, as `make_tight_images.py`'s windows (two colours, a few colours, noise) open beside it at x = 256, 320 and 384. `interop/tight_census.py` finds fill, copy (stream 0), gradient (stream 3), palette with 2 colours (stream 1) and with 5 and 64 colours (stream 2), plus three LastRect updates and one counted one. The expected value is the final screen over a Raw-only connection (`-reference-raw`), compared on colour bits. The windows do not overlap, so every rectangle shows in it. Xtightvnc is used because no other server here emits gradient: TigerVNC 1.13.1 and x11vnc 0.9.16 sent only copy and fill for the same image, and current libvncserver has no gradient code. None of the three servers ever set a reset bit, so resets are tested with hand-built streams in `justvnc-decode`. Xtightvnc offers two security types (None, Tight), which moves ServerInit by a byte compared to the other recordings.

`tigervnc-3.8-none-tight-jpeg` is TigerVNC 1.13.1 at `GEOMETRY=256x128`, showing `make_zrle_image.py`'s image, answering two full Tight updates with quality level 8 offered. Each holds two JPEG rectangles (256x64 and 192x64) and a fill. JPEG is lossy, so the Raw picture cannot be the expected value: against it the JPEG pixels differ by 1.5 to 2.6 on average and up to 28. The expected value is `.libjpeg.bin`, the same JFIF data decoded by Pillow's libjpeg (`interop/tight_jpeg_reference.py`). zune-jpeg was measured against it at max 2, mean 0.02, from IDCT and upsampling rounding. The test allows max 3, mean 0.1: an order of magnitude below the loss itself, so a real decoding error cannot pass.

The client bytes of these recordings carry the SetEncodings the session sent when they were recorded. `tigervnc-3.8-none-retro-update` was re-recorded when CopyRect joined the list, and its server bytes came out identical. Since ZRLE joined, tests cut SetEncodings out of recordings before comparing (`tests/common`), and `handshake.rs` alone pins the list. A server answers with any encoding the client offered, so a recording made with a shorter list stays a valid answer.
