#!/bin/sh
set -eu

profile=/profile/chrome
password=/profile/.vnc-passwd
umask 077
mkdir -p "$profile"
# Chrome may leave these behind when Docker kills or replaces the container.
if ! rm -f -- "$profile/SingletonLock" "$profile/SingletonCookie" "$profile/SingletonSocket" 2>/dev/null; then
    echo "browser-start: profile_lock_cleanup_failed" >&2
    exit 78
fi
if ! test -f "$password"; then
    python3 -c '
import secrets
import string
import subprocess
from pathlib import Path
path = Path("/profile/.vnc-passwd")
password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(8))
encoded = subprocess.run(["tigervncpasswd", "-f"], input=(password + "\n").encode(),
                         capture_output=True, check=True).stdout
temporary = path.with_suffix(".tmp")
temporary.write_bytes(encoded)
temporary.replace(path)
'
fi

Xtigervnc "$DISPLAY" -geometry 1600x1000 -depth 24 -rfbport 5900 \
    -localhost no -SecurityTypes VncAuth -PasswordFile "$password" -nolisten tcp &
display_pid=$!
trap 'kill -TERM "$display_pid" 2>/dev/null || true' EXIT

attempt=0
until xdotool getdisplaygeometry >/dev/null 2>&1; do
    kill -0 "$display_pid"
    attempt=$((attempt + 1))
    test "$attempt" -lt 100
    sleep 0.1
done
openbox &
dbus-run-session -- google-chrome-stable --user-data-dir="$profile" \
    --remote-debugging-port=9222 --no-first-run about:blank &
chrome_pid=$!
trap 'kill -TERM "$chrome_pid" 2>/dev/null || true; wait "$chrome_pid" || true; exit 0' TERM INT
wait "$chrome_pid"
