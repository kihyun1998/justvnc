set -e
if [ -n "$VNC_PASSWORD" ]; then
  printf '%s\n' "$VNC_PASSWORD" | vncpasswd -f > /tmp/passwd
  set -- -SecurityTypes VncAuth -PasswordFile /tmp/passwd
  if [ -n "$TLS_USER" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=justvnc-test \
      -keyout /tmp/key.pem -out /tmp/cert.pem
    useradd "$TLS_USER"
    printf '%s:%s\n' "$TLS_USER" "$VNC_PASSWORD" | chpasswd
    set -- -SecurityTypes X509Plain,X509Vnc,X509None -PasswordFile /tmp/passwd \
      -X509Cert /tmp/cert.pem -X509Key /tmp/key.pem -PlainUsers "$TLS_USER" -PAMService tigervnc
  fi
else
  set -- -SecurityTypes None
fi
# GEOMETRY: screen size (default 1024x768). XVNC_ARGS: extra Xvnc arguments, e.g. -retro.
# shellcheck disable=SC2086
exec Xvnc :0 -rfbport 5900 -geometry "${GEOMETRY:-1024x768}" -depth 24 -desktop justvnc-test -AlwaysShared "$@" $XVNC_ARGS
