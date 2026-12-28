# Recording fixtures

The `justvnc-tigervnc` image and its `GEOMETRY` and `XVNC_ARGS` settings are in [`development.md`](development.md), under Interop tests.

Session tests are driven by bytes recorded from real servers. The recorder needs `pycryptodome` (`pip install pycryptodome`) for VNC authentication:

```sh
python interop/record_handshake.py HOST PORT crates/justvnc-client/tests/fixtures/<server>-<version>-<case> \
  [--version 3.3|3.7|3.8] [--password PW] [--username NAME] [--vencrypt 1|2|260|261|262] [--update]
```

It writes `<prefix>.server.bin` and `<prefix>.client.bin`. `--update` also asks for one full Raw update. Keep its screen small (`GEOMETRY=48x24`); a 1024x768 update is 3 MB. `--vencrypt` takes security type 19 and that subtype. What crosses before TLS goes to the two files, and what crosses inside it, decrypted, to `<prefix>.tls.server.bin` and `<prefix>.tls.client.bin`; the certificate is not checked. Record from a container started with `TLS_USER` ([`development.md`](development.md)). For a 3.3 or 3.7 server, use `interop/x11vnc`, which takes `RFB_VERSION` and `VNC_PASSWORD`:

```sh
podman build -t justvnc-x11vnc interop/x11vnc
podman run -d --rm --name jv-x11 -e RFB_VERSION=3.3 -p 15910:5900 justvnc-x11vnc
```

For what a server sends between updates (clipboard, bell), `interop/record_server_messages.py` runs X commands in the container. With `--extended-clipboard` it offers Extended Clipboard and answers the server's *caps* and *notify*:

```sh
python interop/record_server_messages.py 127.0.0.1 15900 <prefix> --extended-clipboard --exec "podman exec jv-tiger" \
  "printf 'text' | xsel -i -b"
```

For updates, `interop/record_updates.py` takes a list of steps (`full`, `incremental`, `pointer:X,Y`, `size:WxH`, `run:CMD`) and records each update the server sends:

```sh
python interop/record_updates.py 127.0.0.1 15930 <prefix> --exec "podman exec jv-rec" \
  "run:(xlogo -geometry 40x40+8+8 &); sleep 1" full "run:xdotool search --class xlogo windowmove 50 30" incremental full
```

By default it offers the encodings the session asks for by default (DesktopSize, LastRect, CopyRect, Tight, ZRLE, Raw), without Extended Clipboard, Fence and ContinuousUpdates, whose messages it does not read, without ExtendedDesktopSize and QEMU Extended Key Event, which the session offers only when asked to, and without the two cursor pseudo-encodings, so the pointer stays in the picture; `--encodings 0` asks for Raw only, which gives a reference picture for a compressed recording. The ZRLE fixture was made like this, on x11vnc (`GEOMETRY` sets its screen size):

```sh
python interop/make_zrle_image.py zrle-test.xwd
podman run -d --rm --name jv-rec -e GEOMETRY=256x128 -p 15930:5900 justvnc-x11vnc
podman cp zrle-test.xwd jv-rec:/tmp/zrle-test.xwd
python interop/record_updates.py 127.0.0.1 15930 <prefix> --exec "podman exec jv-rec" \
  "run:(xwud -in /tmp/zrle-test.xwd -geometry +0+0 &); sleep 1.5" full full
python interop/record_updates.py 127.0.0.1 15930 <prefix>-reference-raw --exec "podman exec jv-rec" --encodings 0 full
python interop/zrle_census.py <prefix>.server.bin
```

`zrle_census.py` lists which ZRLE subencodings a recording holds. The ZRLE recording offers `--encodings=-223,1,16,0`, since Tight is now ahead of ZRLE in the default list.

The Tight fixture comes from Xtightvnc (`interop/tightvnc`), with the windows from `make_tight_images.py` opened beside the ZRLE image:

```sh
python interop/make_zrle_image.py .; python interop/make_tight_images.py .
podman build -t justvnc-tightvnc interop/tightvnc
podman run -d --rm --name jv-rec -e GEOMETRY=512x128 -p 15940:5900 justvnc-tightvnc
for f in zrle-test tight-mono tight-indexed tight-noise; do podman cp $f.xwd jv-rec:/tmp/$f.xwd; done
python interop/record_updates.py 127.0.0.1 15940 <prefix> --exec "podman exec jv-rec" \
  "run:(xwud -in /tmp/zrle-test.xwd -geometry +0+0 &); sleep 1.5" full \
  "run:(xwud -in /tmp/tight-mono.xwd -geometry +256+0 &); sleep 1" incremental \
  "run:(xwud -in /tmp/tight-indexed.xwd -geometry +320+0 &); sleep 1" incremental \
  "run:(xwud -in /tmp/tight-noise.xwd -geometry +384+0 &); sleep 1" incremental
python interop/record_updates.py 127.0.0.1 15940 <prefix>-reference-raw --exec "podman exec jv-rec" --encodings 0 full
python interop/tight_census.py <prefix>.server.bin
```

The JPEG fixture comes from TigerVNC with a quality level offered (`-24` is level 8), and its expected pixels from Pillow:

```sh
python interop/record_updates.py 127.0.0.1 15930 <prefix> --exec "podman exec jv-rec" --encodings=-223,-224,1,7,16,0,-24   "run:(xwud -in /tmp/zrle-test.xwd -geometry +0+0 &); sleep 1.5" full full
python interop/tight_jpeg_reference.py <prefix>.server.bin <prefix>.libjpeg.bin [<raw-reference>.server.bin]
```

The cursor fixtures come from the interop container (`jv-tiger`, started with `-retro`), one offering Cursor (`-239`) and one Cursor With Alpha (`-314`):

```sh
python interop/record_updates.py 127.0.0.1 15900 <prefix>-cursor --exec "podman exec jv-tiger" --encodings=-239,16,0 \
  full pointer:200,100 incremental "run:xdotool mousemove 600 400; sleep 1.5" incremental
```

The desktop size fixture comes from TigerVNC with a small screen, offering ExtendedDesktopSize (`-308`):

```sh
podman run -d --rm --name jv-rec -e GEOMETRY=48x24 -e XVNC_ARGS=-retro -p 15930:5900 justvnc-tigervnc
python interop/record_updates.py 127.0.0.1 15930 <prefix> --exec "podman exec jv-rec" --encodings=-223,-308,16,0 \
  full incremental size:64x32 incremental incremental size:20000x600 incremental size:48x24 incremental
```

Name a fixture after the server that produced it, and note where it came from in the map note for that area.

The pixel format fixtures are TigerVNC showing colour ramps, recorded once per format with `--pixel-format` (bits-per-pixel, depth, big-endian, then the maxes and shifts):

```sh
python interop/make_ramp_image.py ramp.xwd
podman run -d --rm --name jv-ramp -e GEOMETRY=256x16 -p 15960:5900 justvnc-tigervnc
podman cp ramp.xwd jv-ramp:/tmp/ramp.xwd
python interop/record_updates.py 127.0.0.1 15960 <prefix>-xrgb --exec "podman exec jv-ramp" --encodings 0 \
  "run:(xwud -in /tmp/ramp.xwd -geometry +0+0 &); sleep 1.5" full
python interop/record_updates.py 127.0.0.1 15960 <prefix>-rgb565 --exec "podman exec jv-ramp" --encodings 0 \
  --pixel-format=16,16,0,31,63,31,11,5,0 full
```

To find out what a server is without recording it, `interop/probe_target.py` prints a report: the ProtocolVersion string, the security types offered, ServerInit, and the encoding the server answers each encoding offer with. It keeps no pixels and prints no challenge or response, so it is the way to look at a server whose screen or password must not reach this public repository (#32):

```sh
python interop/probe_target.py HOST PORT [--password PW]
```

To record a real Viewer, put `interop/record_relay.py` between it and a server. It writes `<prefix>.viewer.bin` and `<prefix>.server.bin` when the Viewer disconnects:

```sh
python interop/record_relay.py 15951 127.0.0.1 15950 <prefix>
```

Then connect the Viewer to `127.0.0.1::15951`. A Viewer's fixtures live in `crates/justvnc-server/tests/fixtures/`.
