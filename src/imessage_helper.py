"""Text-only Messages bridge protocol over a Gateway-owned SSH session."""
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys


SEND_SCRIPT = """on run argv
with timeout of 10 seconds
tell application "Messages"
set svc to first service whose service type is iMessage
send (item 2 of argv) to buddy (item 1 of argv) of svc
end tell
end timeout
end run"""


def emit(**frame):
    print(json.dumps(frame, ensure_ascii=True), flush=True)


def bridge(connection, sender, cursor, frames):
    head = connection.execute(
        "SELECT COALESCE(MAX(ROWID), 0) FROM message"
    ).fetchone()[0]
    if cursor is None:
        cursor = head
    if cursor > head:
        emit(kind="error", reason="checkpoint_ahead_of_database")
        return
    emit(kind="ready", version=1, cursor=cursor)

    while True:
        rows = connection.execute(
            """SELECT m.ROWID, m.guid, m.text
               FROM message m JOIN handle h ON h.ROWID = m.handle_id
               WHERE m.ROWID > ? AND m.is_from_me = 0
                 AND m.service = 'iMessage' AND h.id = ?
                 AND EXISTS (
                     SELECT 1 FROM chat_message_join j
                     JOIN chat c ON c.ROWID = j.chat_id
                     WHERE j.message_id = m.ROWID AND c.style = 45
                       AND c.chat_identifier = h.id
                       AND (SELECT count(*) FROM chat_handle_join ch WHERE ch.chat_id = c.ROWID) = 1
                   )
                 AND m.text IS NOT NULL AND trim(m.text) <> ''
               ORDER BY m.ROWID LIMIT 32""",
            (cursor, sender),
        ).fetchall()
        for rowid, guid, body in rows:
            emit(kind="message", cursor=rowid, guid=guid, text=body)
            cursor = rowid

        if not select.select([frames], [], [], 0 if rows else 1)[0]:
            continue
        line = frames.readline()
        if not line:
            return
        request = json.loads(line)
        if request["kind"] == "ack":
            continue
        if request["kind"] != "send":
            emit(kind="error", reason="invalid_request")
            return
        try:
            result = subprocess.run(
                ["/usr/bin/osascript", "-", sender, request["text"]],
                input=SEND_SCRIPT,
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=14,
            )
            outcome = "accepted" if result.returncode == 0 else "unknown"
            diagnostic = result.stderr
            reason = "accepted" if result.returncode == 0 else "applescript_failed"
            code = result.returncode
            if "(-1743)" in result.stderr:
                reason = "applescript_automation_denied"
            elif "(-1728)" in result.stderr:
                reason = "applescript_object_unavailable"
            elif "(-1712)" in result.stderr:
                reason = "applescript_timeout"
        except subprocess.TimeoutExpired as error:
            outcome, reason, code = "unknown", "applescript_timeout", None
            diagnostic = (error.stderr or b"").decode("utf-8", errors="replace")
        except OSError:
            outcome, reason, code = "unknown", "applescript_spawn_failed", None
            diagnostic = ""
        emit(kind="send_result", id=request["id"], outcome=outcome, reason=reason, code=code, diagnostic=diagnostic[:8192], incomplete=len(diagnostic) > 8192)


def main():
    frames = os.fdopen(sys.stdin.fileno(), "rb", buffering=0, closefd=False)
    request = json.loads(frames.readline())
    if request.get("kind") != "start" or request.get("version") != 1:
        emit(kind="error", reason="invalid_handshake")
        return
    database = Path.home() / "Library" / "Messages" / "chat.db"
    try:
        with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as connection:
            bridge(connection, request["sender"], request.get("cursor"), frames)
    except sqlite3.Error:
        emit(kind="error", reason="messages_database_unavailable")


if __name__ == "__main__":
    main()
