# Development

## Gates

The same checks CI runs (`.github/workflows/ci.yml`):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build -p justvnc-proto --target wasm32-unknown-unknown
cargo build -p justvnc-proto --target wasm32-unknown-unknown --features rsa-aes
cargo build -p justvnc-proto --target wasm32-unknown-unknown --features ms-logon
```

The umbrella crate `justvnc` is checked with every combination of its features (CI uses `cargo-hack`):

```sh
cargo hack check -p justvnc --feature-powerset --no-dev-deps
```

Its README examples are doc tests, compiled when `client`, `server`, `proxy`, `tokio`, `tls` and `rsa-aes` are all on, so `cargo test --workspace --all-features` fails if they drift from the API.

The JPEG tests run only with the feature: `cargo test --workspace --all-features`. CI also runs `cargo test --workspace` to cover the session without it.

## Interop tests

Interop tests connect to a real VNC server and are `#[ignore]`d by default. The servers are the containers defined under `interop/` (Docker or Podman). TigerVNC runs four times: without a password, with one and TigerVNC's default security types (anonymous TLS or none), with a certificate, and with an RSA key:

```sh
podman build -t justvnc-tigervnc interop/tigervnc
podman run -d --rm --name jv-tiger -e XVNC_ARGS="-retro -RawKeyboard=1" -p 15900:5900 justvnc-tigervnc
podman run -d --rm --name jv-tiger-auth -e VNC_PASSWORD=justvnc-secret \
  -e XVNC_ARGS="-SecurityTypes TLSVnc,VncAuth" -p 15901:5900 justvnc-tigervnc
podman run -d --rm --name jv-tiger-tls -e VNC_PASSWORD=justvnc-secret -e TLS_USER=justvnc \
  -e XVNC_ARGS=-retro -p 15902:5900 justvnc-tigervnc
podman run -d --rm --name jv-tiger-rsa -e VNC_PASSWORD=justvnc-secret -e RSA_USER=justvnc \
  -e XVNC_ARGS=-retro -p 15903:5900 justvnc-tigervnc
JUSTVNC_TIGERVNC_ADDR=127.0.0.1:15900 JUSTVNC_TIGERVNC_AUTH_ADDR=127.0.0.1:15901 \
JUSTVNC_TIGERVNC_TLS_ADDR=127.0.0.1:15902 JUSTVNC_TIGERVNC_RSA_ADDR=127.0.0.1:15903 \
JUSTVNC_TIGERVNC_EXEC="podman exec jv-tiger" JUSTVNC_TIGERVNC_RSA_EXEC="podman exec jv-tiger-rsa" \
  cargo test -p justvnc-client --features tls,rsa-aes --test interop -- --ignored --test-threads=1
podman rm -f jv-tiger jv-tiger-auth jv-tiger-tls jv-tiger-rsa
```

The Proxy's interop tests take the same variables and containers, all but `JUSTVNC_TIGERVNC_RSA_EXEC`:

```sh
JUSTVNC_TIGERVNC_ADDR=127.0.0.1:15900 JUSTVNC_TIGERVNC_AUTH_ADDR=127.0.0.1:15901 \
JUSTVNC_TIGERVNC_TLS_ADDR=127.0.0.1:15902 JUSTVNC_TIGERVNC_RSA_ADDR=127.0.0.1:15903 \
JUSTVNC_TIGERVNC_EXEC="podman exec jv-tiger" \
  cargo test -p justvnc-proxy --features tls,rsa-aes --test interop -- --ignored --test-threads=1
```

The tests share one X server (its clipboard, pointer and size), so they run one at a time. `JUSTVNC_TIGERVNC_EXEC` is how a test runs X tools (`xsel`, `xev`, `xkbbell`, `xlogo`, `xdotool`) inside the container, and `JUSTVNC_TIGERVNC_RSA_EXEC` the same for the one with an RSA key.

The container takes `GEOMETRY` (default `1024x768`) and `XVNC_ARGS`; `-retro` draws a known stipple the frame test checks, and `-RawKeyboard=1` has TigerVNC go by a key's position where the client sends one, which the test of key positions needs. A KeyEvent still arrives by its keysym.

With `TLS_USER` beside `VNC_PASSWORD`, the container makes a self-signed certificate when it starts, adds that user with that password, and offers only the certificate subtypes of VeNCrypt. With `RSA_USER` instead, it makes an RSA key and offers only RSA-AES. No private key is kept in this public repository: the tests make their certificates and keys when they run, too.

Ports 15900 to 15903 avoid a VNC server that may already be listening on 5900 locally (see `docs/map/rfb-handshake.md`). CI uses 5900 to 5903.

### UltraVNC

UltraVNC runs on Windows only, so CI does not run these tests. Run them by hand against servers you set up, on a Windows that is not somebody's working machine (a virtual machine, Windows Sandbox, another PC):

```sh
JUSTVNC_ULTRAVNC_IV_ADDR=192.0.2.1:5900 JUSTVNC_ULTRAVNC_III_ADDR=192.0.2.2:5900 \
JUSTVNC_ULTRAVNC_II_ADDR=192.0.2.3:5900 \
JUSTVNC_ULTRAVNC_USERNAME=vnctest JUSTVNC_ULTRAVNC_PASSWORD=... \
  cargo test -p justvnc-client --features tokio,ms-logon --test interop -- --ignored --test-threads=1 --nocapture ultravnc
```

Each address needs its own version: 1.8.3.2 or later for IV, 1.8.2.3 to 1.8.3.1 for III, and an older one, such as 1.6.1.0, for II. To run the tests of one version alone, end the command with `--exact` and its two names, such as `ultravnc::receives_a_picture_with_iv ultravnc::reports_a_wrong_password_with_iv`. The tests print the reason a server gives for a wrong password.

- In the server's `ultravnc.ini`, `MSLogonRequired=1` under `[admin]` turns the login on, and `group1` under `[admin_auth]` names the Windows group that may log in (`VNCACCESS` where nothing is set). `NewMSLogon` under `[admin]` picks between two ways to check the account. The versions tried read the file in `C:\ProgramData\UltraVNC`.
- For 1.6.1.0 in Windows Sandbox, set `EnableDriver=0` under `[poll]`. Without it the login works and mostly no picture follows.
- Make a Windows account for the test, with a password used nowhere else: with II and III it can be read or worked out on a shared network. Remove it and the server afterwards.
- The server's log says what failed: "credential authentication failed" for IV means that the bytes did not decrypt, and "CheckUserGroupPasswordUni result=0" that they did and Windows refused the account.

Write the versions and what came of them in `docs/map/rfb-handshake.md`, "MS-Logon".

## Fuzzing

The fuzz targets live in `fuzz/`, a crate outside the workspace that builds on nightly with `cargo-fuzz`. CI runs each for a minute with the recorded fixtures as seeds:

```sh
cargo install cargo-fuzz --version 0.13.2 --locked
python3 fuzz/seed_corpus.py
cd fuzz && cargo +nightly fuzz run server_messages corpus/server_messages -- -max_total_time=60 -timeout=10
```

The targets are `server_messages` and `client_messages` (framing in each direction), `client_handshake`, `client_session` (the whole client, decoding included), `server_session`, `proxy_session` (both legs, interleaved) and `record_replay` (a Recording read and replayed). On Windows, run them in a Linux container or WSL; see `docs/map/fuzzing.md`. A crash is fixed and its input kept as an ordinary test in the crate it was found in.

`crates/justvnc-proto/tests/raised_limits.rs` only fails on a 32-bit target. CI runs it on i686: `cargo test -p justvnc-proto --target i686-unknown-linux-gnu`.

## Example Viewer

```sh
cargo run -p justvnc-client --features tls,rsa-aes --example viewer -- 127.0.0.1:15900
```

`JUSTVNC_PASSWORD` sets the password, and `JUSTVNC_USERNAME` the user name for a server that asks for both. Where the server's certificate is not trusted, or the server has an RSA key, the Viewer prints the fingerprint and asks on the terminal; the window opens only after `yes`. A dev build decrypts RSA-AES slowly (`docs/map/rfb-handshake.md`): add `--release` for a large screen. It prints whether the session is encrypted. It syncs the local clipboard both ways, so running it replaces whatever the clipboard held.

## Example server

```sh
cargo run -p justvnc-server --features tls,rsa-aes --example pattern -- 127.0.0.1:15950
```

It serves a 640x480 gradient with a white square moving by CopyRect and prints the Viewer's input. The `r` key switches the desktop to 800x600 and back. `JUSTVNC_PASSWORD` turns on VNC authentication. Built with `--features tokio` alone, the example has no encrypted login.

`JUSTVNC_LOGINS` names the logins it offers instead, most preferred first and separated by commas: `None`, `VncAuth`, `X509None`, `X509Vnc`, `X509Plain`, `RA2`, `RA2_256`, `RA2ne` and `RA2ne_256`. The ones that start with `X509` need `JUSTVNC_CERTIFICATE` and `JUSTVNC_CERTIFICATE_KEY`, the ones with `RA2` need `JUSTVNC_RSA_KEY`, all three PEM files. With `JUSTVNC_USERNAME` set, a login that asks for a user name takes only that one. Make the files outside the repository, which is public:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout key.pem -out cert.pem
openssl genrsa -out rsa.pem 2048
JUSTVNC_LOGINS=X509Plain,RA2_256 JUSTVNC_USERNAME=alice JUSTVNC_PASSWORD=secret \
JUSTVNC_CERTIFICATE=cert.pem JUSTVNC_CERTIFICATE_KEY=key.pem JUSTVNC_RSA_KEY=rsa.pem \
  cargo run -p justvnc-server --features tls,rsa-aes --example pattern -- 127.0.0.1:15950
```

## Example Proxy

```sh
JUSTVNC_TOKEN=token123 cargo run -p justvnc-proxy --features tls,rsa-aes --example proxy -- 127.0.0.1:15952 127.0.0.1:15900
```

Viewers connect to 127.0.0.1:15952; with `JUSTVNC_TOKEN` set they authenticate with it. `JUSTVNC_LOGINS` and the variables that go with it choose their logins, as in the example server. `JUSTVNC_TARGET_PASSWORD` is the Target's own password, and `JUSTVNC_TARGET_USERNAME` the user name for a Target that asks for both.

Where the Target has a certificate or an RSA key, the example prints its SHA-256 fingerprint. It goes on where the fingerprint equals `JUSTVNC_TARGET_SHA256` (hex), or, with that unset, where the operating system trusts the certificate. `JUSTVNC_TARGET_REQUIRE_ENCRYPTION=1` refuses a Target whose leg would not be encrypted. Built with `--features tokio` alone, the example has no encrypted login. A dev build decrypts RSA-AES slowly (`docs/map/relaying-through-a-proxy.md`): add `--release` for a large screen.

`JUSTVNC_BLOCK_CLIPBOARD=1` drops clipboard text both ways; each session's lifecycle events are printed.

## Recordings

The `proxy` example records each session when `JUSTVNC_RECORD` names a directory, and the `replay` example plays a Recording in a window, in real time (Space pauses):

```sh
JUSTVNC_RECORD=recordings cargo run -p justvnc-proxy --features tokio --example proxy -- 127.0.0.1:15952 127.0.0.1:15900
cargo run -p justvnc-record --features replay --example replay -- recordings/<file>.jvrec
```

The `frames` example exports a Recording as PNG keyframes and changed regions with an `index.csv` (keyframe interval in seconds, default 60):

```sh
cargo run -p justvnc-record --features frames --example frames -- recordings/<file>.jvrec frames-out [SECONDS]
```

A Recording holds what the user typed, passwords included; keep it like one.

## Recording fixtures

Before recording a fixture or probing a server, read [`recording-fixtures.md`](recording-fixtures.md).
