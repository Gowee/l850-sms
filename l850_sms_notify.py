#!/usr/bin/env python3
"""
Minimal user-session desktop notifier for l850-sms (standard library only).

Subscribes to the Server-Sent Events stream at /api/events on loopback (no
polling) and shows clickable libnotify popups via `notify-send` that open the
matching SMS conversation URL with `xdg-open`. Runs cleanly as a
`systemd --user` service without exposing desktop DBus to the root daemon.
"""
import json
import os
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

BASE_URL = os.environ.get("L850_SMS_URL", "http://127.0.0.1:8787").rstrip("/")
HIDE_BODY = os.environ.get("L850_SMS_HIDE_BODY", "0") in ("1", "true", "yes")
OPEN_CMD = os.environ.get("L850_SMS_OPEN_CMD", "xdg-open")
NOTIFY_BIN = os.environ.get("L850_SMS_NOTIFY_BIN", "notify-send")
RECONNECT_SEC = float(os.environ.get("L850_SMS_RECONNECT", "3.0"))


def build_sms_url(base_url, peer, sim_id=""):
    params = {"peer": peer}
    if sim_id:
        params["sim"] = sim_id
    return f"{base_url.rstrip('/')}/?{urllib.parse.urlencode(params)}"


def parse_sse_line(raw_line):
    """Parse one SSE `data: <json>` line; return dict or None."""
    line = raw_line.decode("utf-8", "replace").strip() if isinstance(raw_line, (bytes, bytearray)) else raw_line.strip()
    if not line.startswith("data:"):
        return None
    try:
        obj = json.loads(line[5:].strip())
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


def format_notification(item, hide_body=False):
    peer = item.get("peer") or "Unknown"
    sim_label = (item.get("sim_label") or "").strip()
    sim_id = (item.get("sim_id") or "").strip()
    sim_tag = sim_label or (f"SIM ···{sim_id[-4:]}" if sim_id else "")
    title = f"SMS from {peer} · {sim_tag}" if sim_tag else f"SMS from {peer}"
    if hide_body:
        body = "New message (click to open)"
    else:
        body = " ".join((item.get("body") or "").split())[:160] or "(empty)"
    return title, body


def _notify_and_open(item):
    title, body = format_notification(item, hide_body=HIDE_BODY)
    url = build_sms_url(BASE_URL, item.get("peer") or "", item.get("sim_id") or "")
    try:
        res = subprocess.run(
            [NOTIFY_BIN, "-a", "L850 SMS", "-u", "normal", "-A", "default=Open", title, body],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if res.stdout.strip() in ("default", "open", "0"):
            subprocess.Popen(
                [OPEN_CMD, url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
    except Exception as e:
        print(f"notify error: {e}", file=sys.stderr, flush=True)


def run_self_test():
    url = build_sms_url("http://127.0.0.1:8787/", "+15551234567", "89000000000000000001")
    assert url == "http://127.0.0.1:8787/?peer=%2B15551234567&sim=89000000000000000001", url
    assert parse_sse_line(b": keepalive\n") is None
    assert parse_sse_line(b"\n") is None
    ev = parse_sse_line(b'data: {"type": "sms", "id": 2, "peer": "+15550001", "body": "Code 123456", "sim_id": "890000001234"}\n')
    assert ev is not None and ev["type"] == "sms" and ev["id"] == 2
    assert format_notification(ev, hide_body=False) == ("SMS from +15550001 · SIM ···1234", "Code 123456")
    assert format_notification(ev, hide_body=True) == ("SMS from +15550001 · SIM ···1234", "New message (click to open)")
    print("ALL NOTIFY SELF-TESTS PASSED")


def main():
    if "--self-test" in sys.argv:
        run_self_test()
        return
    req = urllib.request.Request(
        f"{BASE_URL}/api/events",
        headers={"Accept": "text/event-stream"},
    )
    while True:
        try:
            with urllib.request.urlopen(req, timeout=45.0) as resp:
                for raw_line in resp:
                    ev = parse_sse_line(raw_line)
                    if ev and ev.get("type") == "sms":
                        threading.Thread(target=_notify_and_open, args=(ev,), daemon=True).start()
        except Exception:
            pass
        time.sleep(RECONNECT_SEC)


if __name__ == "__main__":
    main()
