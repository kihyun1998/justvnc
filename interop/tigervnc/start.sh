set -e
# TLS_USER and RSA_USER: a user of the container who logs in with VNC_PASSWORD.
add_user() {
  useradd "$1"
  printf '%s:%s\n' "$1" "$VNC_PASSWORD" | chpasswd
}
if [ -n "$VNC_PASSWORD" ]; then
  printf '%s\n' "$VNC_PASSWORD" | vncpasswd -f > /tmp/passwd
  set -- -SecurityTypes VncAuth -PasswordFile /tmp/passwd
  if [ -n "$TLS_USER" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=justvnc-test \
      -keyout /tmp/key.pem -out /tmp/cert.pem
    add_user "$TLS_USER"
    set -- -SecurityTypes X509Plain,X509Vnc,X509None -PasswordFile /tmp/passwd \
      -X509Cert /tmp/cert.pem -X509Key /tmp/key.pem -PlainUsers "$TLS_USER" -PAMService tigervnc
  elif [ -n "$RSA_USER" ]; then
    openssl genrsa -traditional -out /tmp/rsa.pem 2048
    add_user "$RSA_USER"
    set -- -SecurityTypes RA2ne,RA2ne_256,RA2,RA2_256 -PasswordFile /tmp/passwd \
      -RSAKey /tmp/rsa.pem -RequireUsername=1 -PlainUsers "$RSA_USER" -PAMService tigervnc \
      -BlacklistThreshold 1000
  fi
else
  set -- -SecurityTypes None
fi
# GEOMETRY: screen size (default 1024x768). XVNC_ARGS: extra Xvnc arguments, e.g. -retro.
# shellcheck disable=SC2086
exec Xvnc :0 -rfbport 5900 -geometry "${GEOMETRY:-1024x768}" -depth 24 -desktop justvnc-test -AlwaysShared "$@" $XVNC_ARGS
