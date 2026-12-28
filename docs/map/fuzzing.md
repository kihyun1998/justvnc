# Fuzzing

The fuzz targets in `fuzz/` feed arbitrary bytes to what reads a peer's bytes. They look for panics, hangs and allocations past the limits, and each checks a property a crash alone would not show.

`fuzz/` is its own workspace, not a member of the repository's: it builds on nightly with sanitizers, so the workspace gates never build it. CI checks its format and lints in the fuzz job.

## What each target checks

- **`server_messages`** frames a stream with `ServerMessageReader`. The pixel format, framebuffer size, LastRect, Extended Clipboard, the two cursor pseudo-encodings, ExtendedDesktopSize, Fence, ContinuousUpdates and whether a ServerCutText over the limit is accepted come from the input too, because a Proxy frames with whatever format its Viewer chose. Two readers run side by side: one always sees the rest of the stream, the other first sees only half of it. The half must either frame the same piece or return `Ok(None)` and leave the reader as if it had not been called. A reader that kept state from a call that waited would frame the rest of the stream wrongly, and only once bytes arrived split at that point.
- **`client_handshake`** feeds the same server bytes all at once and in chunks of a size the input picks. Both must end with the same result and send the same bytes. Flags set a password and a user name, say that the host can do TLS or judge a server's key, and require encryption. With either of the two the input also says how many of the server's bytes come before the host starts TLS or accepts the key; the rest are what the server sent after. No input finds its way through RSA-AES by itself, so with one more flag the target plays that server from the key on: it sends a random number and the right hash, and encrypts the rest of the input as messages. The random numbers and the client's key come from fixed seeds, so an input does the same in every run. A login completed where encryption was required must be encrypted, and without a password 130 and 6 must not be chosen from a list that holds None. The seeds hold each recorded VeNCrypt login, one for each RSA-AES type, kind of credentials and result, with encryption required and not, and each RSA-AES type offered beside None to a client without a password.
- **`client_session`** runs `ClientSession` with the `jpeg` feature on, so ZRLE, Tight, the JPEG decoder, both cursor forms and the Extended Clipboard messages all see the input. A flag has the host send clipboard text after each chunk, so requests and peeks find text to answer with; the seeds add those two messages and libvncserver's *caps* to the TigerVNC recording, the *caps* also with a size too small for that text, so that sending it is refused. The recording with Latin-1 clipboard text is also seeded with a ServerCutText over the limit after it, here and in `server_messages`. Another flag turns desktop size requests on and has the host make one after each chunk, seeded with the TigerVNC recording that holds ExtendedDesktopSize. A third turns continuous updates on after each chunk, seeded with a recording that has EndOfContinuousUpdates and a fence put in. It also checks that an error sticks (`framebuffer-updates.md`, "After an error"), and that none of the host's text is sent before the session is connected (`rfb-handshake.md`, "What the host gives during the login").

- **`client_messages`** frames the Viewer's messages with `ClientMessageReader`, with the same half-the-bytes check as `server_messages`.
- **`server_session`** runs `ServerSession` against a 64x32 framebuffer whose `read` asserts that every rectangle it is asked for lies inside it. The input picks the version, the security type, whether authentication is accepted, and whether a change is reported after each chunk. It checks that an error sticks.

- **`proxy_session`** feeds a `ProxySession` chunks the input marks as from the Viewer or from the Target, deciding authentication and the Target leg from a flags byte, and checks that an error sticks on both legs. Seeded with a recorder's handshake and a TigerVNC recording; two minutes ran about 20 000 inputs without a finding.

- **`record_replay`** reads arbitrary bytes as a Recording and replays them to the end, checking that replay stops at its first error. Its seed is TigerVNC's CopyRect session written as the Proxy would, one entry per message (`seed_corpus.py`); it replays without error.

## Time bound per input

CI passes `-timeout=10`. A decoder that stops making progress hangs instead of failing: with the ZRLE inflate limit removed (#7), the inflate loop never ends. The timeout turns that into a finding. That mutation, run against `client_session`, was reported as a timeout after 14 seconds.

## Measured

Each target was checked by planting a bug and watching it found within 150 seconds: Tight fill framed without its TPIXEL (out-of-bounds slice), the update header kept after waiting (`server_messages` split assertion), handshake bytes past a step dropped (`client_handshake` assertion), the session error not stored, and the ZRLE inflate limit removed (timeout). The two server-side targets (#11) were checked the same way: a SetEncodings framed before all its bytes arrived (`client_messages` split assertion) and an update request not clipped to the framebuffer (`server_session`'s bounds assertion in `read`). For RSA-AES (#25) two bugs were planted: types 6 and 130 taken where encryption is required, and the bytes that arrive with the server's random number dropped. Each failed its `client_handshake` assertion, in a loop outside libFuzzer that fed the target its seeds and small changes to them. In two-minute runs, `client_messages` ran about 21 000 inputs a second and `server_session` about 2 200.

Found by the first five-minute run of `client_session`: a server pixel format with a shift past the pixel's width (`framebuffer-updates.md`, "Invalid formats"). Kept as `crates/justvnc-client/tests/fixtures/fuzz-tight-blue-shift-38.server.bin`, the minimized input without its two flag bytes.

`client_session` runs at about 75 inputs a second against about 40 000 for the other two. Its seeds are whole recordings of up to 256 KB, and inflating them under ASan costs about 65 ms each. A one-minute CI run is a smoke test for it, not a search.

## Windows

`cargo fuzz run` builds on Windows but the targets do not start: with ASan, the `clang_rt.asan_dynamic` DLL Visual Studio 2019 ships does not match nightly's LLVM (`STATUS_DLL_INIT_FAILED`), and with `-s none` linking fails. Run them in a Linux container with `rustlang/rust:nightly` and `cargo-fuzz` installed, with the repository mounted. The Podman machine has 2 GiB, so pass `-rss_limit_mb=1536`.
