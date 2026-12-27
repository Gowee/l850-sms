#!/usr/bin/env python3
"""
l850-sms: Minimal local SMS daemon + SQLite storage + Web UI
for Fibocom L850-GL (Intel XMM7360) on Linux mainframe iosm driver.

Zero third-party dependencies (Python standard library only).
"""

import hashlib
import json
import logging
import os
import queue
import random
import re
import select
import signal
import sqlite3
import struct
import sys
import termios
import threading
import time
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BIND_HOST = os.environ.get("L850_SMS_BIND", "127.0.0.1")
BIND_PORT = int(os.environ.get("L850_SMS_PORT", "8787"))
DB_PATH = os.environ.get("L850_SMS_DB", "/var/lib/l850-sms/sms.db")
RPC_DEV = os.environ.get("L850_SMS_RPC", "/dev/wwan0xmmrpc0")
AT_DEV = os.environ.get("L850_SMS_AT", "/dev/wwan0at1")
FCC_KEY = bytes.fromhex(os.environ.get("L850_SMS_FCC_KEY", "3df8c719").strip())

# XMM7360 RPC call / unsolicited IDs
RPC_SIM_OPEN = 0x01
RPC_CALL_CS_INIT = 0x24
RPC_CBS_INIT = 0x25
RPC_SS_INIT = 0x26
RPC_SMS_INIT = 0x30
RPC_SMS_INCOMING_ACK = 0x36
RPC_CALL_PS_INIT = 0x3A
RPC_NET_OPEN = 0x53
RPC_SYS_GET_INFO = 0x7C
RPC_MODE_SET = 0x12F
RPC_CPS_SET_MODE = 0x1F
RPC_CPS_SET_STACK_MODE = 0x20
RPC_FCC_QUERY = 0x18E
RPC_FCC_GEN_CHAL = 0x190
RPC_FCC_VER_CHAL = 0x192

UNSOL_SMS_INCOMING = 0x32
UNSOL_NAMES = {
    0x32: "UtaMsSmsIncomingIndCb",
    0x33: "UtaMsSmsSendRspCb",
    0x35: "UtaMsSmsSetMemoryAvailableRspCb",
    0x37: "UtaMsSmsSimMsgCacheFinishedIndCb",
    0x39: "UtaMsSmsSimMsgCountRspCb",
    0x57: "UtaMsNetCellInfoIndCb",
    0x58: "UtaMsNetConnectionInfoIndCb",
    0x130: "UtaModeSetRspCb",
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("l850-sms")

# ---------------------------------------------------------------------------
# 3GPP TS 23.040 PDU & GSM-7 / UCS-2 codec
# ---------------------------------------------------------------------------

GSM7_DEFAULT = (
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./"
    "0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿"
    "abcdefghijklmnopqrstuvwxyzäöñüà"
)
GSM7_EXT = {
    0x0A: "\f", 0x14: "^", 0x28: "{", 0x29: "}", 0x2F: "\\",
    0x3C: "[", 0x3D: "~", 0x3E: "]", 0x40: "|", 0x65: "€",
}


def decode_semi_octets(raw_hex):
    out = []
    for i in range(0, len(raw_hex), 2):
        pair = raw_hex[i:i + 2]
        if len(pair) < 2:
            break
        lo, hi = pair[1], pair[0]
        if lo != "F":
            out.append(lo)
        if hi != "F":
            out.append(hi)
    return "".join(out)


def encode_semi_octets(digits):
    s = digits + ("F" if len(digits) % 2 == 1 else "")
    out = bytearray()
    for i in range(0, len(s), 2):
        out.append((int(s[i + 1], 16) << 4) | int(s[i], 16))
    return bytes(out)


def decode_gsm7(data, septet_count, skip_septets=0):
    if not data:
        return ""
    septets = []
    bits = 0
    bit_count = 0
    for b in data:
        bits |= b << bit_count
        bit_count += 8
        while bit_count >= 7:
            septets.append(bits & 0x7F)
            bits >>= 7
            bit_count -= 7
    septets = septets[skip_septets:skip_septets + septet_count]
    out = []
    esc = False
    for s in septets:
        if esc:
            out.append(GSM7_EXT.get(s, ""))
            esc = False
        elif s == 0x1B:
            esc = True
        elif s < len(GSM7_DEFAULT):
            out.append(GSM7_DEFAULT[s])
    return "".join(out)


def decode_address(addr_len_digits, toa, raw_bytes):
    if addr_len_digits == 0:
        return ""
    addr_type = (toa >> 4) & 0x07
    if addr_type == 5:  # Alphanumeric
        n_chars = (addr_len_digits * 4) // 7
        return decode_gsm7(raw_bytes, n_chars, skip_septets=0)
    num = decode_semi_octets(raw_bytes.hex().upper())
    return ("+" + num) if addr_type == 1 else num


def decode_scts(b):
    if len(b) < 7:
        return ""
    digits = [((x & 0x0F), (x >> 4)) for x in b[:7]]
    yy = digits[0][0] * 10 + digits[0][1]
    mm = digits[1][0] * 10 + digits[1][1]
    dd = digits[2][0] * 10 + digits[2][1]
    hh = digits[3][0] * 10 + digits[3][1]
    mi = digits[4][0] * 10 + digits[4][1]
    ss = digits[5][0] * 10 + digits[5][1]
    tz_raw = b[6]
    tz_sign = "-" if (tz_raw & 0x08) else "+"
    tz_q = ((tz_raw & 0x07) * 10) + ((tz_raw >> 4) & 0x0F)
    tz_h, tz_m = divmod(tz_q * 15, 60)
    return f"20{yy:02d}-{mm:02d}-{dd:02d} {hh:02d}:{mi:02d}:{ss:02d} {tz_sign}{tz_h:02d}:{tz_m:02d}"


def decode_sms_deliver_pdu(raw_bytes):
    """
    Decode a 3GPP TS 23.040 SMS-DELIVER PDU (bytes or hex str).
    Strictly slices user data by UDL so fixed-length RPC buffers never leak trailing bytes.
    """
    raw = bytes.fromhex(raw_bytes.strip()) if isinstance(raw_bytes, str) else bytes(raw_bytes)
    if len(raw) < 12:
        raise ValueError("PDU too short")

    idx = 0
    smsc_len = raw[idx]
    idx += 1
    smsc = ""
    if smsc_len > 0:
        if idx + smsc_len > len(raw):
            raise ValueError("Truncated SMSC")
        smsc_toa = raw[idx]
        smsc = decode_semi_octets(raw[idx + 1:idx + smsc_len].hex().upper())
        if ((smsc_toa >> 4) & 0x07) == 1:
            smsc = "+" + smsc
        idx += smsc_len

    first_octet = raw[idx]
    idx += 1
    mti = first_octet & 0x03
    udhi = bool(first_octet & 0x40)
    if mti != 0:
        raise ValueError(f"Unsupported MTI={mti} (expected SMS-DELIVER=0)")

    oa_len = raw[idx]
    idx += 1
    oa_toa = raw[idx]
    idx += 1
    oa_bytes_len = (oa_len + 1) // 2
    if idx + oa_bytes_len + 10 > len(raw):
        raise ValueError("Truncated header")
    sender = decode_address(oa_len, oa_toa, raw[idx:idx + oa_bytes_len])
    idx += oa_bytes_len

    _pid = raw[idx]
    dcs = raw[idx + 1]
    idx += 2
    ts = decode_scts(raw[idx:idx + 7])
    idx += 7
    udl = raw[idx]
    idx += 1

    if (dcs & 0x0C) == 0x08:  # UCS-2 (UDL = bytes)
        ud_byte_len = udl
        enc = "UCS2"
    elif (dcs & 0x0C) == 0x04:  # 8-bit binary (UDL = bytes)
        ud_byte_len = udl
        enc = "8BIT"
    else:  # GSM 7-bit (UDL = septets)
        ud_byte_len = (udl * 7 + 7) // 8
        enc = "GSM7"

    ud = raw[idx:idx + ud_byte_len]
    concat = None
    ud_offset = 0
    skip_septets = 0
    if udhi and ud:
        udhl = ud[0]
        if 1 + udhl <= len(ud):
            udh = ud[1:1 + udhl]
            ud_offset = 1 + udhl
            p = 0
            while p + 2 <= len(udh):
                iei, ielen = udh[p], udh[p + 1]
                ied = udh[p + 2:p + 2 + ielen]
                if iei == 0x00 and ielen == 3:
                    concat = (ied[0], ied[1], ied[2])
                elif iei == 0x08 and ielen == 4:
                    concat = ((ied[0] << 8) | ied[1], ied[2], ied[3])
                p += 2 + ielen
            skip_septets = (ud_offset * 8 + 6) // 7

    if enc == "UCS2":
        text = ud[ud_offset:].decode("utf-16-be", errors="replace")
    elif enc == "8BIT":
        text = ud[ud_offset:].hex()
    else:
        text = decode_gsm7(ud, udl, skip_septets=skip_septets if udhi else 0)

    return {
        "smsc": smsc,
        "sender": sender,
        "time": ts,
        "enc": enc,
        "dcs": dcs,
        "concat": concat,
        "text": text,
    }


def encode_ucs2_submit_pdus(number, text):
    """
    Encode SMS-SUBMIT PDU(s) using UCS-2 (UTF-16BE).
    Supports single SMS (<= 70 UTF-16 code units) and multipart concat SMS (67 per part).
    Returns list of (tpdu_len, pdu_hex) tuples ready for AT+CMGF=0 / AT+CMGS=<tpdu_len>.
    """
    clean = number.strip()
    if clean.startswith("+"):
        toa = 0x91
        digits = clean[1:]
    else:
        toa = 0x81
        digits = clean
    if not digits.isdigit() or not (3 <= len(digits) <= 20):
        raise ValueError(f"Invalid destination number: {number!r}")

    da_len = len(digits)
    da_bcd = encode_semi_octets(digits)
    utf16 = text.encode("utf-16-be")

    if len(utf16) <= 140:
        chunks = [(None, utf16)]
    else:
        ref = random.randint(1, 255)
        pos = 0
        parts = []
        while pos < len(utf16):
            step = 134
            if pos + step < len(utf16):
                hi_word = struct.unpack(">H", utf16[pos + step - 2:pos + step])[0]
                if 0xD800 <= hi_word <= 0xDBFF:
                    step -= 2
            parts.append(utf16[pos:pos + step])
            pos += step
        if len(parts) > 255:
            raise ValueError("Message too long (exceeds 255 SMS parts)")
        total = len(parts)
        chunks = [(bytes([0x05, 0x00, 0x03, ref, total, i]), pdata) for i, pdata in enumerate(parts, 1)]

    results = []
    for udh, payload in chunks:
        first_octet = 0x11 | (0x40 if udh else 0x00)
        ud = (udh + payload) if udh else payload
        tpdu = (
            bytes([first_octet, 0x00, da_len, toa])
            + da_bcd
            + bytes([0x00, 0x08, 0xA7, len(ud)])
            + ud
        )
        full_pdu = b"\x00" + tpdu
        results.append((len(tpdu), full_pdu.hex().upper()))
    return results


def is_plain_gsm_ascii(text):
    return all(32 <= ord(ch) <= 126 or ch in "\r\n" for ch in text) and len(text) <= 160


# ---------------------------------------------------------------------------
# Minimal XMM7360 RPC codec (no dependency on xmm7360-pci-utils-git)
# ---------------------------------------------------------------------------

def asn_int4(val):
    return b"\x02\x04" + struct.pack(">L", val & 0xFFFFFFFF)


def read_asn_int(data, pos):
    if pos + 2 > len(data) or data[pos] != 0x02:
        raise ValueError(f"Expected ASN.1 INTEGER at {pos}")
    length = data[pos + 1]
    pos += 2
    if pos + length > len(data):
        raise ValueError("Truncated ASN.1 INTEGER")
    return int.from_bytes(data[pos:pos + length], "big", signed=False), pos + length


def read_asn_bytes_payload(data, pos):
    """
    Parse XMMRPC byte-string encoding:
      0x55 <ber-len> 0x02 0x04 <len32> 0x02 0x04 <flag> <raw bytes>
    """
    if pos >= len(data) or data[pos] != 0x55:
        raise ValueError(f"Expected 0x55 tag at {pos}")
    pos += 1
    first = data[pos]
    pos += 1
    if first & 0x80:
        nlen = first & 0x7F
        ber_len = int.from_bytes(data[pos:pos + nlen], "big")
        pos += nlen
    else:
        ber_len = first
    payload_len, pos = read_asn_int(data, pos)
    _flag, pos = read_asn_int(data, pos)
    end = pos + payload_len
    if end > len(data):
        raise ValueError("Truncated byte-string payload")
    return data[pos:end], pos + max(payload_len, ber_len)


def parse_rpc_frame(msg):
    """
    Parse an XMM7360 RPC frame matching xmm7360-pci framing:
      - txid == 0x11000100: sync response
      - (txid & 0xFFFFFF00) == 0x11000100:
          - code >= 2000: async_ack
          - code < 2000:  async response (strip leading echoed txid ASN int)
      - otherwise: unsolicited indication
    """
    if len(msg) < 20:
        raise ValueError(f"RPC frame too short ({len(msg)})")
    l0 = struct.unpack("<L", msg[:4])[0]
    l1, p = read_asn_int(msg, 4)
    code, p = read_asn_int(msg, p)
    txid = struct.unpack(">L", msg[p:p + 4])[0]
    body = msg[p + 4:]

    if txid == 0x11000100:
        mtype = "response"
    elif (txid & 0xFFFFFF00) == 0x11000100:
        if code >= 2000:
            mtype = "async_ack"
        else:
            mtype = "response"
            # Strip echoed transaction id ASN.1 int if present
            if len(body) >= 6 and body[0] == 0x02:
                echoed, next_p = read_asn_int(body, 0)
                if echoed == txid:
                    body = body[next_p:]
    else:
        mtype = "unsolicited"

    return {"type": mtype, "code": code, "txid": txid, "body": body, "len": l0, "len_be": l1}


def build_sms_incoming_ack_body(tipd, sim_id=0, result=0x27, pdu=b"", txid=0x11000100):
    """
    Build UtaMsSmsIncomingSmsAck (0x36) body (sent with is_async=False, raw txid=0x11000100).
    Disassembly-verified from WinIhvRil.dll (RemUtaMsSmsIncomingSmsAck, RVA 0x2d18e0):
      wire after raw txid: L(txid) B(0) S(176, align=2) B(pdu_len) L(result) B(tipd) L(sim_id)
    Note:
      - B(0) at RVA 0x2d1a19 is the non-NULL pointer flag (B(2) when the ACK struct is NULL).
      - Result enum (Intel UtaMsSms internal, not raw 3GPP RP-Cause):
          0x27 = positive RP-ACK / success
          0x28 = negative / failure (e.g. memory capacity exceeded)
          0x26 = UTA_SMS_BUSY (driver cannot queue/store MT SMS)
          0x18 = generic failure fallback
      - S(176) carries 2 trailing alignment bytes (0xb2 / 0x02) because 18 bytes follow it.
    """
    p = bytes(pdu)[:176]
    s176 = (
        b"\x55\x81\xb0"
        + asn_int4(0xB2)
        + asn_int4(0x02)
        + p.ljust(176, b"\x00")
        + b"\x00\x00"
    )
    return (
        asn_int4(txid)
        + b"\x02\x01\x00"
        + s176
        + bytes([0x02, 0x01, len(p)])
        + asn_int4(result)
        + bytes([0x02, 0x01, tipd & 0xFF])
        + asn_int4(sim_id)
    )


RULE_ACTIONS = ("noack", "ack", "busy", "fail", "drop", "drop-ack")


def match_sms_rule(rules_text, sender, body):
    """
    Return (action, matched_rule_line) for the first matching rule, or ("", "").
    Rule syntax (one per line, '#' for comments):
      - Optional action prefix: `<action> | <pattern>` where <action> is one of
        noack (default), ack, busy (0x26), fail (0x28), drop, drop-ack.
      - Pattern:
          num:<prefix> or digits/+prefix  -> matches sender.startswith(prefix)
          kw:<text> or any other text     -> case-insensitive substring in body
    """
    if not rules_text:
        return "", ""
    sender_s = (sender or "").strip()
    body_l = (body or "").lower()
    for raw in rules_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        action = "noack"
        pattern = line
        if "|" in line:
            head, tail = line.split("|", 1)
            head_l = head.strip().lower()
            if head_l in RULE_ACTIONS:
                action = head_l
                pattern = tail.strip()
        if not pattern:
            continue
        if pattern.lower().startswith("num:"):
            prefix = pattern[4:].strip()
            if prefix and sender_s.startswith(prefix):
                return action, line
        elif pattern.lower().startswith("kw:"):
            kw = pattern[3:].strip().lower()
            if kw and kw in body_l:
                return action, line
        elif re.fullmatch(r"\+?\d+", pattern):
            if sender_s.startswith(pattern):
                return action, line
        else:
            if pattern.lower() in body_l:
                return action, line
    return "", ""


def parse_sms_incoming_ind(raw_msg):
    """
    Parse UtaMsSmsIncomingIndCb (0x32) frame.
    Wire order: B(sim_id), L, S(SMSC+TPDU, 176), B(tpdu_len), L, H, L, B(tipd), L
    """
    frame = parse_rpc_frame(raw_msg)
    if frame["code"] != UNSOL_SMS_INCOMING:
        raise ValueError(f"Not SMS incoming ind: 0x{frame['code']:x}")
    body = frame["body"]
    sim_id, p = read_asn_int(body, 0)
    _unk, p = read_asn_int(body, p)
    pdu_buf, p_after = read_asn_bytes_payload(body, p)
    decoded = decode_sms_deliver_pdu(pdu_buf)
    sim_id = 0
    tpdu_len = None
    tipd = None
    try:
        tpdu_len, q = read_asn_int(body, p_after)
        _l1, q = read_asn_int(body, q)
        _h1, q = read_asn_int(body, q)
        _l2, q = read_asn_int(body, q)
        tipd, q = read_asn_int(body, q)
        if q < len(body) and body[q] == 0x02:
            sim_id, _q = read_asn_int(body, q)
    except ValueError:
        pass
    decoded["sim_id"] = sim_id
    decoded["tpdu_len"] = tpdu_len
    decoded["tipd"] = tipd
    # Keep msg_handle for metadata display (prefer tipd since it identifies the RP transaction)
    decoded["msg_handle"] = tipd if tipd is not None else tpdu_len
    return decoded


def extract_all_ints(data):
    out = []
    pos = 0
    while pos < len(data):
        if data[pos] == 0x02:
            try:
                val, pos = read_asn_int(data, pos)
                out.append(val)
                continue
            except ValueError:
                break
        pos += 1
    return out


def parse_iccid_from_at(resp):
    """Extract ICCID (18-22 digits/hex) from AT+CCID / AT+ICCID / AT+CRSM response."""
    if not resp or "ERROR" in resp:
        return ""
    m = re.search(r'\+CRSM:\s*144\s*,\s*0\s*,\s*"?([0-9A-Fa-f]{18,22})"?', resp)
    if m:
        return decode_semi_octets(m.group(1).upper())
    m = re.search(r"\b(89\d{16,20})\b", resp)
    if m:
        return m.group(1)
    return ""


def parse_msisdn_from_cnum(resp):
    if not resp or "ERROR" in resp:
        return ""
    m = re.search(r'\+CNUM:\s*"[^"]*"\s*,\s*"([^"]+)"', resp)
    return m.group(1).strip() if m else ""


# ---------------------------------------------------------------------------
# SQLite storage
# ---------------------------------------------------------------------------

class SmsStore:
    def __init__(self, db_path):
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sim_id TEXT NOT NULL DEFAULT '',
                    direction TEXT NOT NULL,
                    peer TEXT NOT NULL,
                    smsc TEXT DEFAULT '',
                    body TEXT NOT NULL,
                    sms_time TEXT DEFAULT '',
                    created_at INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    ref_id TEXT DEFAULT '',
                    error TEXT DEFAULT '',
                    enc TEXT DEFAULT '',
                    dcs TEXT DEFAULT '',
                    parts INTEGER NOT NULL DEFAULT 1,
                    msg_handle TEXT DEFAULT '',
                    ack_status TEXT DEFAULT '',
                    ack_rule TEXT DEFAULT '',
                    seen_count INTEGER NOT NULL DEFAULT 1,
                    last_seen_at INTEGER,
                    is_read INTEGER NOT NULL DEFAULT 0,
                    dedup_key TEXT UNIQUE
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sms_parts (
                    sim_id TEXT NOT NULL DEFAULT '',
                    sender TEXT NOT NULL,
                    ref_num INTEGER NOT NULL,
                    total INTEGER NOT NULL,
                    seq INTEGER NOT NULL,
                    text TEXT NOT NULL,
                    sms_time TEXT DEFAULT '',
                    smsc TEXT DEFAULT '',
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (sim_id, sender, ref_num, total, seq)
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sim_cards (
                    iccid TEXT PRIMARY KEY,
                    label TEXT NOT NULL DEFAULT '',
                    msisdn TEXT NOT NULL DEFAULT '',
                    operator TEXT NOT NULL DEFAULT '',
                    csca TEXT NOT NULL DEFAULT '',
                    last_seen INTEGER NOT NULL
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL DEFAULT ''
                )
                """
            )
            # Lightweight migration for older DBs
            migrations = {
                "messages": [
                    ("sim_id", "TEXT NOT NULL DEFAULT ''"),
                    ("enc", "TEXT DEFAULT ''"),
                    ("dcs", "TEXT DEFAULT ''"),
                    ("parts", "INTEGER NOT NULL DEFAULT 1"),
                    ("msg_handle", "TEXT DEFAULT ''"),
                    ("ack_status", "TEXT DEFAULT ''"),
                    ("ack_rule", "TEXT DEFAULT ''"),
                    ("seen_count", "INTEGER NOT NULL DEFAULT 1"),
                    ("last_seen_at", "INTEGER"),
                ],
                "sms_parts": [
                    ("sim_id", "TEXT NOT NULL DEFAULT ''"),
                ],
            }
            for tbl, cols_to_add in migrations.items():
                existing = {r[1] for r in self.conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
                for col, col_def in cols_to_add:
                    if col not in existing:
                        self.conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {col_def}")
            self.conn.commit()

    def _make_dedup_key(self, sim_id, direction, peer, sms_time, body):
        return hashlib.sha256(f"{sim_id}|{direction}|{peer}|{sms_time}|{body}".encode("utf-8")).hexdigest()

    def upsert_sim(self, iccid, operator="", csca="", msisdn=""):
        if not iccid:
            return
        now = int(time.time())
        with self.lock:
            self.conn.execute(
                """
                INSERT INTO sim_cards (iccid, label, msisdn, operator, csca, last_seen)
                VALUES (?, '', ?, ?, ?, ?)
                ON CONFLICT(iccid) DO UPDATE SET
                    operator = CASE WHEN excluded.operator != '' THEN excluded.operator ELSE sim_cards.operator END,
                    csca = CASE WHEN excluded.csca != '' THEN excluded.csca ELSE sim_cards.csca END,
                    msisdn = CASE WHEN sim_cards.msisdn = '' AND excluded.msisdn != '' THEN excluded.msisdn ELSE sim_cards.msisdn END,
                    last_seen = excluded.last_seen
                """,
                (iccid, msisdn, operator, csca, now),
            )
            self.conn.commit()

    def update_sim_meta(self, iccid, label=None, msisdn=None):
        if not iccid:
            raise ValueError("missing iccid")
        with self.lock:
            row = self.conn.execute("SELECT * FROM sim_cards WHERE iccid=?", (iccid,)).fetchone()
            if not row:
                raise ValueError("SIM not found")
            new_label = row["label"] if label is None else label.strip()[:64]
            new_msisdn = row["msisdn"] if msisdn is None else msisdn.strip()[:32]
            self.conn.execute(
                "UPDATE sim_cards SET label=?, msisdn=? WHERE iccid=?",
                (new_label, new_msisdn, iccid),
            )
            self.conn.commit()
            updated = self.conn.execute("SELECT * FROM sim_cards WHERE iccid=?", (iccid,)).fetchone()
            return dict(updated)

    def list_sims(self):
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT s.*,
                       (SELECT COUNT(*) FROM messages m WHERE m.sim_id = s.iccid) AS message_count
                FROM sim_cards s
                ORDER BY s.last_seen DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_setting(self, key, default=""):
        with self.lock:
            row = self.conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key, value):
        with self.lock:
            self.conn.execute(
                """
                INSERT INTO settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """,
                (key, value),
            )
            self.conn.commit()

    def save_incoming(self, sender, body, sms_time="", smsc="", concat=None, is_read=0,
                      sim_id="", enc="", dcs="", msg_handle="", ack_status="", ack_rule=""):
        now = int(time.time())
        parts = 1
        if concat:
            ref_num, total, seq = concat
            parts = total
            with self.lock:
                self.conn.execute(
                    """
                    INSERT OR IGNORE INTO sms_parts
                    (sim_id, sender, ref_num, total, seq, text, sms_time, smsc, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (sim_id, sender, ref_num, total, seq, body, sms_time, smsc, now),
                )
                rows = self.conn.execute(
                    "SELECT seq, text, sms_time, smsc FROM sms_parts WHERE sim_id=? AND sender=? AND ref_num=? AND total=? ORDER BY seq",
                    (sim_id, sender, ref_num, total),
                ).fetchall()
                self.conn.commit()
                if len(rows) < total:
                    log.info("Buffered concat SMS part %d/%d from %s (ref=%d)", seq, total, sender, ref_num)
                    return False, None
                body = "".join(r["text"] for r in rows)
                sms_time = rows[0]["sms_time"] or sms_time
                smsc = rows[0]["smsc"] or smsc
                self.conn.execute(
                    "DELETE FROM sms_parts WHERE sim_id=? AND sender=? AND ref_num=? AND total=?",
                    (sim_id, sender, ref_num, total),
                )
                self.conn.commit()

        dkey = self._make_dedup_key(sim_id, "in", sender, sms_time, body)
        with self.lock:
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO messages
                (sim_id, direction, peer, smsc, body, sms_time, created_at, status,
                 enc, dcs, parts, msg_handle, ack_status, ack_rule, seen_count, last_seen_at, is_read, dedup_key)
                VALUES (?, 'in', ?, ?, ?, ?, ?, 'received', ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (sim_id, sender, smsc, body, sms_time, now, enc, dcs, parts, msg_handle, ack_status, ack_rule, now, is_read, dkey),
            )
            if cur.rowcount == 0:
                self.conn.execute(
                    """
                    UPDATE messages
                    SET seen_count = seen_count + 1,
                        last_seen_at = ?,
                        ack_status = CASE WHEN ? != '' THEN ? ELSE ack_status END,
                        ack_rule = CASE WHEN ? != '' THEN ? ELSE ack_rule END
                    WHERE dedup_key = ?
                    """,
                    (now, ack_status, ack_status, ack_rule, ack_rule, dkey),
                )
                self.conn.commit()
                return False, None
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM messages WHERE id=?", (cur.lastrowid,)).fetchone()
            return True, dict(row)

    def save_outgoing(self, peer, body, status, ref_id="", error="", sim_id="", enc="", parts=1):
        now = int(time.time())
        sms_time = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
        if len(sms_time) >= 5 and sms_time[-5] in "+-":
            sms_time = sms_time[:-2] + ":" + sms_time[-2:]
        with self.lock:
            cur = self.conn.execute(
                """
                INSERT INTO messages
                (sim_id, direction, peer, smsc, body, sms_time, created_at, status,
                 ref_id, error, enc, dcs, parts, msg_handle, seen_count, last_seen_at, is_read, dedup_key)
                VALUES (?, 'out', ?, '', ?, ?, ?, ?, ?, ?, ?, '', ?, '', 1, ?, 1, NULL)
                """,
                (sim_id, peer, body, sms_time, now, status, str(ref_id), error, enc, parts, now),
            )
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM messages WHERE id=?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def list_conversations(self, query="", sim_id=""):
        clauses = []
        params = []
        if sim_id:
            clauses.append("sim_id = ?")
            params.append(sim_id)
        if query.strip():
            q = f"%{query.strip()}%"
            clauses.append("(peer LIKE ? OR body LIKE ?)")
            params.extend([q, q])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sim_filter = "AND u.sim_id = m.sim_id" if sim_id else ""
        with self.lock:
            rows = self.conn.execute(
                f"""
                SELECT m.*,
                       COALESCE(s.label, '') AS sim_label,
                       COALESCE(s.msisdn, '') AS sim_msisdn,
                       (SELECT COUNT(*) FROM messages u WHERE u.peer = m.peer {sim_filter} AND u.direction='in' AND u.is_read=0) AS unread,
                       (SELECT COUNT(*) FROM messages t WHERE t.peer = m.peer {"AND t.sim_id = m.sim_id" if sim_id else ""}) AS total
                FROM messages m
                LEFT JOIN sim_cards s ON s.iccid = m.sim_id
                WHERE m.id IN (
                    SELECT MAX(id) FROM messages {where} GROUP BY {"peer" if not sim_id else "sim_id, peer"}
                )
                ORDER BY m.id DESC
                """,
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def list_messages(self, peer, sim_id=""):
        with self.lock:
            if sim_id:
                self.conn.execute(
                    "UPDATE messages SET is_read=1 WHERE peer=? AND sim_id=? AND direction='in' AND is_read=0",
                    (peer, sim_id),
                )
                rows = self.conn.execute(
                    """
                    SELECT m.*, COALESCE(s.label, '') AS sim_label, COALESCE(s.msisdn, '') AS sim_msisdn
                    FROM messages m
                    LEFT JOIN sim_cards s ON s.iccid = m.sim_id
                    WHERE m.peer=? AND m.sim_id=?
                    ORDER BY m.id ASC
                    """,
                    (peer, sim_id),
                ).fetchall()
            else:
                self.conn.execute(
                    "UPDATE messages SET is_read=1 WHERE peer=? AND direction='in' AND is_read=0",
                    (peer,),
                )
                rows = self.conn.execute(
                    """
                    SELECT m.*, COALESCE(s.label, '') AS sim_label, COALESCE(s.msisdn, '') AS sim_msisdn
                    FROM messages m
                    LEFT JOIN sim_cards s ON s.iccid = m.sim_id
                    WHERE m.peer=?
                    ORDER BY m.id ASC
                    """,
                    (peer,),
                ).fetchall()
            self.conn.commit()
            return [dict(r) for r in rows]

    def delete_message(self, msg_id):
        with self.lock:
            cur = self.conn.execute("DELETE FROM messages WHERE id=?", (msg_id,))
            self.conn.commit()
            return cur.rowcount

    def delete_conversation(self, peer, sim_id=""):
        with self.lock:
            if sim_id:
                cur = self.conn.execute("DELETE FROM messages WHERE peer=? AND sim_id=?", (peer, sim_id))
            else:
                cur = self.conn.execute("DELETE FROM messages WHERE peer=?", (peer,))
            self.conn.commit()
            return cur.rowcount


# ---------------------------------------------------------------------------
# L850-GL hardware manager (RPC + AT)
# ---------------------------------------------------------------------------

class EventHub:
    """Minimal in-process Server-Sent Events (SSE) pub/sub hub."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subs = []

    def subscribe(self):
        q = queue.Queue(maxsize=64)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def publish(self, event):
        payload = json.dumps(event, ensure_ascii=False)
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(payload)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(payload)
                except (queue.Empty, queue.Full):
                    pass


class ModemService:
    def __init__(self, store, rpc_dev=RPC_DEV, at_dev=AT_DEV):
        self.store = store
        self.rpc_dev = rpc_dev
        self.at_dev = at_dev
        self.at_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.reinit_event = threading.Event()
        self.events = EventHub()
        self.pending_acks = []
        self.status_lock = threading.Lock()
        self.status = {
            "state": "starting",
            "message": "Initializing modem...",
            "firmware": "",
            "fcc_unlocked": False,
            "cps_stack_on": False,
            "operator": "",
            "cereg": "",
            "creg": "",
            "csca": "",
            "sim_iccid": "",
            "sim_msisdn": "",
            "sim_label": "",
            "last_error": "",
            "last_rx_at": None,
            "updated_at": int(time.time()),
        }

    def set_status(self, **kwargs):
        notify = False
        with self.status_lock:
            prev = (self.status.get("state"), self.status.get("sim_iccid"), self.status.get("operator"))
            self.status.update(kwargs)
            self.status["updated_at"] = int(time.time())
            cur = (self.status.get("state"), self.status.get("sim_iccid"), self.status.get("operator"))
            notify = (cur != prev)
        if notify:
            self.events.publish({"type": "status"})

    def get_status(self):
        with self.status_lock:
            return dict(self.status)

    def _rpc_send(self, fp, cmd, body=None, is_async=False, wait=8.0):
        if body is None:
            body = asn_int4(0)
        tid = 0x11000101 if is_async else 0
        tid_word = 0x11000100 | tid
        total = len(body) + 16 + (6 if tid else 0)
        hdr = struct.pack("<L", total) + asn_int4(total) + asn_int4(cmd) + struct.pack(">L", tid_word)
        if tid:
            hdr += asn_int4(tid)
        os.write(fp, hdr + body)
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            if select.select([fp], [], [], min(0.5, rem))[0]:
                raw = os.read(fp, 131072)
                if not raw:
                    continue
                frame = parse_rpc_frame(raw)
                if frame["type"] == "unsolicited":
                    self._handle_unsolicited(raw, frame)
                elif frame["type"] == "response":
                    return frame
        raise TimeoutError(f"RPC 0x{cmd:x} timeout")

    def _rpc_listen(self, fp, secs):
        end = time.monotonic() + secs
        while time.monotonic() < end and not self.stop_event.is_set() and not self.reinit_event.is_set():
            rem = max(0.05, end - time.monotonic())
            if select.select([fp], [], [], min(0.5, rem))[0]:
                raw = os.read(fp, 131072)
                if not raw:
                    continue
                frame = parse_rpc_frame(raw)
                if frame["type"] == "unsolicited":
                    self._handle_unsolicited(raw, frame)

    def _handle_unsolicited(self, raw, frame):
        code = frame["code"]
        if code == UNSOL_SMS_INCOMING:
            try:
                info = parse_sms_incoming_ind(raw)
                handle = f"tipd=0x{info['tipd']:02x}" if info.get("tipd") is not None else ""
                rules_text = self.store.get_setting("no_ack_rules", "")
                action, matched_rule = match_sms_rule(rules_text, info["sender"], info["text"])
                rpc_sim_id = info.get("sim_id", 0)
                tipd = info.get("tipd")
                if not action:
                    action = "ack"

                # Queue 0x36 ACK/NACK according to selected action
                ack_code = {"ack": 0x27, "drop-ack": 0x27, "busy": 0x26, "fail": 0x28}.get(action)
                if ack_code is not None and tipd is not None:
                    self.pending_acks.append((tipd, rpc_sim_id, ack_code))

                if action in ("drop", "drop-ack"):
                    self.set_status(last_rx_at=int(time.time()))
                    log.info("SMS from %s (%s) dropped by rule %r (action=%s)", info["sender"], info["time"], matched_rule, action)
                    return

                if tipd is None:
                    ack_status = "none"
                elif action == "noack":
                    ack_status = "suppressed"
                elif action == "busy":
                    ack_status = "nack_busy"
                elif action == "fail":
                    ack_status = "nack_fail"
                else:
                    ack_status = "acked"

                inserted, saved_row = self.store.save_incoming(
                    sender=info["sender"],
                    body=info["text"],
                    sms_time=info["time"],
                    smsc=info["smsc"],
                    concat=info["concat"],
                    sim_id=self.get_status().get("sim_iccid", ""),
                    enc=info.get("enc", ""),
                    dcs=f"0x{info['dcs']:02x}" if "dcs" in info else "",
                    msg_handle=handle,
                    ack_status=ack_status,
                    ack_rule=matched_rule,
                )
                self.set_status(last_rx_at=int(time.time()))
                if inserted and saved_row:
                    self.events.publish({
                        "type": "sms",
                        "id": saved_row["id"],
                        "peer": saved_row["peer"],
                        "sim_id": saved_row["sim_id"],
                        "sim_label": self.get_status().get("sim_label", ""),
                        "body": saved_row["body"],
                        "direction": "in",
                        "unread": 1,
                    })
                if matched_rule:
                    log.info("SMS from %s (%s) matched rule %r (action=%s inserted=%s)", info["sender"], info["time"], matched_rule, action, inserted)
                elif inserted:
                    log.info("New SMS saved from %s (%s) tipd=%s", info["sender"], info["time"], tipd)
                else:
                    log.info("Duplicate/partial SMS from %s (%s) tipd=%s", info["sender"], info["time"], tipd)
            except Exception as e:
                log.exception("Failed to parse UtaMsSmsIncomingIndCb: %s", e)
        elif code in UNSOL_NAMES:
            log.debug("RPC unsol %s: %s", UNSOL_NAMES[code], extract_all_ints(frame["body"])[:8])

    def _open_at(self):
        fd = os.open(self.at_dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            attrs = termios.tcgetattr(fd)
            attrs[0] = attrs[1] = attrs[3] = 0
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
        except termios.error:
            pass
        return fd

    def _at_drain(self, fd, timeout=0.05):
        while select.select([fd], [], [], timeout)[0]:
            try:
                if not os.read(fd, 4096):
                    break
            except BlockingIOError:
                break

    def _at_cmd_unlocked(self, fd, cmd, wait=4.0, stop_tokens=None):
        self._at_drain(fd, 0.05)
        os.write(fd, (cmd + "\r").encode("ascii"))
        buf = bytearray()
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            if select.select([fd], [], [], min(0.25, rem))[0]:
                try:
                    chunk = os.read(fd, 4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                buf.extend(chunk)
                text = buf.decode("utf-8", errors="replace")
                if stop_tokens and any(tok in text for tok in stop_tokens):
                    break
                if ("\r\nOK\r\n" in text or "\r\nERROR\r\n" in text
                        or "+CME ERROR:" in text or "+CMS ERROR:" in text):
                    time.sleep(0.05)
                    break
        return buf.decode("utf-8", errors="replace").strip()

    def at_query_status(self):
        if not os.path.exists(self.at_dev):
            return
        with self.at_lock:
            fd = None
            try:
                fd = self._open_at()
                self._at_cmd_unlocked(fd, "ATE0", 1.5)
                self._at_cmd_unlocked(fd, "AT+CMEE=2", 1.5)
                cereg = self._at_cmd_unlocked(fd, "AT+CEREG?", 2.0)
                creg = self._at_cmd_unlocked(fd, "AT+CREG?", 2.0)
                cops = self._at_cmd_unlocked(fd, "AT+COPS?", 2.0)
                csca = self._at_cmd_unlocked(fd, "AT+CSCA?", 2.0)

                # Identify active SIM via ICCID (standard AT+CCID / AT+ICCID / EF_ICCID CRSM)
                iccid = parse_iccid_from_at(self._at_cmd_unlocked(fd, "AT+CCID", 2.0))
                if not iccid:
                    iccid = parse_iccid_from_at(self._at_cmd_unlocked(fd, "AT+ICCID", 2.0))
                if not iccid:
                    iccid = parse_iccid_from_at(self._at_cmd_unlocked(fd, "AT+CRSM=176,12258,0,0,10", 2.0))
                msisdn = parse_msisdn_from_cnum(self._at_cmd_unlocked(fd, "AT+CNUM", 1.5))

                updates = {}
                m = re.search(r"\+CEREG:\s*\d+,(\d+)", cereg)
                if m:
                    updates["cereg"] = m.group(1)
                m = re.search(r"\+CREG:\s*\d+,(\d+)", creg)
                if m:
                    updates["creg"] = m.group(1)
                m = re.search(r'\+COPS:\s*\d+,\d+,"([^"]*)"', cops)
                if m:
                    updates["operator"] = m.group(1)
                m = re.search(r'\+CSCA:\s*"([^"]*)"', csca)
                if m:
                    updates["csca"] = m.group(1)
                if iccid:
                    updates["sim_iccid"] = iccid
                    self.store.upsert_sim(
                        iccid,
                        operator=updates.get("operator", ""),
                        csca=updates.get("csca", ""),
                        msisdn=msisdn,
                    )
                    sim_rows = {s["iccid"]: s for s in self.store.list_sims()}
                    srow = sim_rows.get(iccid, {})
                    updates["sim_label"] = srow.get("label", "")
                    updates["sim_msisdn"] = srow.get("msisdn", msisdn)

                registered = updates.get("cereg") in ("1", "5") or updates.get("creg") in ("1", "5", "6")
                if registered:
                    updates["state"] = "ready"
                    updates["message"] = "Registered, ready for SMS"
                else:
                    updates["state"] = "searching"
                    updates["message"] = "Protocol stack on, searching for network..."
                updates["last_error"] = ""
                self.set_status(**updates)
            except OSError as e:
                log.warning("AT status check failed: %s", e)
                if e.errno == 5:  # EIO
                    self.set_status(
                        state="error",
                        message=f"AT port I/O error on {self.at_dev} (check kernel log / dmesg)",
                        last_error=str(e),
                    )
            except Exception as e:
                log.warning("AT status check failed: %s", e)
            finally:
                if fd is not None:
                    os.close(fd)

    def send_sms(self, number, text):
        number = number.strip()
        if not re.fullmatch(r"\+?\d{3,20}", number):
            raise ValueError("Invalid phone number (digits and optional leading '+' only)")
        if not text:
            raise ValueError("Message body cannot be empty")

        enc_used = "TEXT" if is_plain_gsm_ascii(text) else "UCS2"
        parts_count = 1
        with self.at_lock:
            fd = self._open_at()
            try:
                self._at_cmd_unlocked(fd, "ATE0", 2.0)
                self._at_cmd_unlocked(fd, "AT+CMEE=2", 2.0)
                refs = []
                if is_plain_gsm_ascii(text):
                    resp = self._at_cmd_unlocked(fd, "AT+CMGF=1", 2.5)
                    if "OK" not in resp:
                        raise RuntimeError(f"Failed to set text mode: {resp}")
                    self._at_cmd_unlocked(fd, 'AT+CSCS="GSM"', 2.5)
                    prompt = self._at_cmd_unlocked(fd, f'AT+CMGS="{number}"', 10.0, stop_tokens=[">"])
                    if ">" not in prompt:
                        raise RuntimeError(f"Missing '>' prompt: {prompt}")
                    os.write(fd, text.encode("ascii") + b"\x1a")
                    refs.append(self._read_cmgs_result(fd))
                else:
                    pdus = encode_ucs2_submit_pdus(number, text)
                    parts_count = len(pdus)
                    resp = self._at_cmd_unlocked(fd, "AT+CMGF=0", 2.5)
                    if "OK" not in resp:
                        raise RuntimeError(f"Failed to set PDU mode: {resp}")
                    for tpdu_len, pdu_hex in pdus:
                        prompt = self._at_cmd_unlocked(fd, f"AT+CMGS={tpdu_len}", 10.0, stop_tokens=[">"])
                        if ">" not in prompt:
                            raise RuntimeError(f"Missing '>' prompt for PDU: {prompt}")
                        os.write(fd, pdu_hex.encode("ascii") + b"\x1a")
                        refs.append(self._read_cmgs_result(fd))

                self._at_cmd_unlocked(fd, "AT+CMGF=0", 2.0)
                return self.store.save_outgoing(
                    number, text, status="sent", ref_id=",".join(refs),
                    sim_id=self.get_status().get("sim_iccid", ""),
                    enc=enc_used, parts=parts_count,
                )
            except Exception as e:
                try:
                    self._at_cmd_unlocked(fd, "AT+CMGF=0", 1.5)
                except Exception:
                    pass
                self.store.save_outgoing(
                    number, text, status="failed", error=str(e),
                    sim_id=self.get_status().get("sim_iccid", ""),
                    enc=enc_used, parts=parts_count,
                )
                raise RuntimeError(str(e)) from e
            finally:
                os.close(fd)

    def _read_cmgs_result(self, fd, timeout=30.0):
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            if select.select([fd], [], [], min(0.3, rem))[0]:
                try:
                    chunk = os.read(fd, 4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                buf.extend(chunk)
                text = buf.decode("utf-8", errors="replace")
                if ("\r\nOK\r\n" in text or "\r\nERROR\r\n" in text
                        or "+CME ERROR:" in text or "+CMS ERROR:" in text):
                    break
        out = buf.decode("utf-8", errors="replace").strip()
        m = re.search(r"\+CMGS:\s*(\d+)", out)
        if m and "OK" in out:
            return m.group(1)
        raise RuntimeError(f"Send failed: {out or 'timeout'}")

    def import_sim_sms(self):
        """Read-only import of existing SIM messages into SQLite (does not delete from SIM)."""
        imported = 0
        with self.at_lock:
            fd = self._open_at()
            try:
                self._at_cmd_unlocked(fd, "ATE0", 2.0)
                self._at_cmd_unlocked(fd, "AT+CMGF=0", 2.0)
                self._at_cmd_unlocked(fd, 'AT+CPMS="SM","SM","SM"', 3.0)
                resp = self._at_cmd_unlocked(fd, "AT+CMGL=4", 8.0)
                lines = [ln.strip() for ln in resp.splitlines() if ln.strip()]
                i = 0
                while i < len(lines):
                    if lines[i].startswith("+CMGL:") and i + 1 < len(lines):
                        pdu = lines[i + 1]
                        i += 2
                        try:
                            info = decode_sms_deliver_pdu(pdu)
                            ok, _ = self.store.save_incoming(
                                sender=info["sender"],
                                body=info["text"],
                                sms_time=info["time"],
                                smsc=info["smsc"],
                                concat=info["concat"],
                                is_read=1,
                                sim_id=self.get_status().get("sim_iccid", ""),
                                enc=info.get("enc", ""),
                                dcs=f"0x{info['dcs']:02x}" if "dcs" in info else "",
                            )
                            if ok:
                                imported += 1
                        except Exception as e:
                            log.warning("Skip SIM PDU: %s", e)
                    else:
                        i += 1
            finally:
                os.close(fd)
        return imported

    def _init_modem(self, fp):
        self._rpc_listen(fp, 0.3)

        fcc_resp = self._rpc_send(fp, RPC_FCC_QUERY, is_async=True)
        vals = extract_all_ints(fcc_resp["body"])
        fcc_state = vals[1] if len(vals) >= 3 else 0
        fcc_mode = vals[2] if len(vals) >= 3 else 0
        log.info("FCC status: state=%d mode=%d", fcc_state, fcc_mode)
        if fcc_mode and not fcc_state:
            chal_resp = self._rpc_send(fp, RPC_FCC_GEN_CHAL, is_async=True)
            cvals = extract_all_ints(chal_resp["body"])
            chal_bytes = struct.pack("<L", cvals[1])
            ver = struct.unpack("<L", hashlib.sha256(chal_bytes + FCC_KEY).digest()[:4])[0]
            ver_resp = self._rpc_send(fp, RPC_FCC_VER_CHAL, asn_int4(ver), is_async=True)
            vvals = extract_all_ints(ver_resp["body"])
            if not vvals or vvals[0] != 1:
                raise RuntimeError("FCC unlock failed")
            log.info("FCC unlocked")
        self.set_status(fcc_unlocked=True)

        for cmd in (
            RPC_SMS_INIT,
            RPC_CBS_INIT,
            RPC_NET_OPEN,
            RPC_CALL_CS_INIT,
            RPC_CALL_PS_INIT,
            RPC_SS_INIT,
            RPC_SIM_OPEN,
        ):
            self._rpc_send(fp, cmd, asn_int4(0), wait=6.0)

        self._rpc_send(fp, RPC_MODE_SET, asn_int4(0) + asn_int4(15) + asn_int4(1), wait=8.0)
        self._rpc_listen(fp, 2.0)

        # Windows WinIhvRil.dll FUN_MODE_STACK_ON (runtime RPC only, no NVM writes)
        self._rpc_send(fp, RPC_CPS_SET_STACK_MODE, asn_int4(1) + asn_int4(0), wait=8.0)
        self._rpc_send(
            fp,
            RPC_CPS_SET_MODE,
            asn_int4(0x10) + asn_int4(0) + asn_int4(0) + asn_int4(1) + asn_int4(0),
            wait=8.0,
        )
        self.set_status(cps_stack_on=True, state="searching", message="Protocol stack on, registering...")
        self._rpc_listen(fp, 3.0)

        try:
            fw_resp = self._rpc_send(fp, RPC_SYS_GET_INFO, asn_int4(0) + b"\x55\x00" + asn_int4(0) * 3, wait=4.0)
            m = re.search(rb"[0-9]+\.[0-9]+\.[0-9.]+", fw_resp["body"])
            if m:
                self.set_status(firmware=m.group(0).decode("ascii"))
        except Exception:
            pass

        self.at_query_status()
        if self.get_status().get("cereg") not in ("1", "5"):
            with self.at_lock:
                fd = None
                try:
                    fd = self._open_at()
                    self._at_cmd_unlocked(fd, "AT+COPS=0", 30.0)
                except Exception as e:
                    log.warning("AT+COPS=0 error: %s", e)
                finally:
                    if fd is not None:
                        os.close(fd)
            self._rpc_listen(fp, 3.0)
            self.at_query_status()

    def run_loop(self):
        while not self.stop_event.is_set():
            self.reinit_event.clear()
            fp = None
            try:
                self.set_status(state="initializing", message=f"Connecting to {self.rpc_dev}...", last_error="")
                fp = os.open(self.rpc_dev, os.O_RDWR | os.O_SYNC)
                self._init_modem(fp)

                next_status = time.monotonic() + 20.0
                while not self.stop_event.is_set() and not self.reinit_event.is_set():
                    while self.pending_acks and not self.stop_event.is_set():
                        tipd, rpc_sim_id, ack_result = self.pending_acks.pop(0)
                        try:
                            ack_resp = self._rpc_send(
                                fp,
                                RPC_SMS_INCOMING_ACK,
                                build_sms_incoming_ack_body(tipd, sim_id=rpc_sim_id, result=ack_result),
                                is_async=False,
                                wait=4.0,
                            )
                            ack_vals = extract_all_ints(ack_resp["body"])
                            log.info("Sent UtaMsSmsIncomingSmsAck tipd=0x%02x sim=%d result=0x%02x resp=%s", tipd & 0xFF, rpc_sim_id, ack_result, ack_vals)
                        except Exception as e:
                            log.warning("UtaMsSmsIncomingSmsAck tipd=0x%02x result=0x%02x failed: %s", tipd & 0xFF, ack_result, e)
                    if select.select([fp], [], [], 1.0)[0]:
                        raw = os.read(fp, 131072)
                        if not raw:
                            raise OSError("RPC EOF")
                        frame = parse_rpc_frame(raw)
                        if frame["type"] == "unsolicited":
                            self._handle_unsolicited(raw, frame)
                    if time.monotonic() >= next_status:
                        next_status = time.monotonic() + 30.0
                        self.at_query_status()
            except OSError as e:
                if e.errno == 5:  # EIO
                    msg = f"Modem I/O error on {self.rpc_dev} (check kernel log / dmesg)"
                else:
                    msg = f"Cannot open/read {self.rpc_dev}: {e}"
                log.error(msg)
                self.set_status(state="error", message=msg, last_error=str(e), cps_stack_on=False)
                self.reinit_event.wait(timeout=15.0)
            except Exception as e:
                log.exception("Modem loop error: %s", e)
                self.set_status(state="error", message=f"Modem error: {e}", last_error=str(e))
                self.reinit_event.wait(timeout=15.0)
            finally:
                if fp is not None:
                    try:
                        os.close(fp)
                    except Exception:
                        pass

    def trigger_reinit(self):
        self.reinit_event.set()

    def stop(self):
        self.stop_event.set()
        self.reinit_event.set()


# ---------------------------------------------------------------------------
# Embedded single-page Web UI (strictly safe DOM API, no innerHTML with data)
# ---------------------------------------------------------------------------

INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>L850 SMS</title>
<style>
  :root {
    --bg: #f6f7f9;
    --panel: #ffffff;
    --border: #e3e6ec;
    --text: #1b2028;
    --muted: #667085;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --in-bg: #eef2f6;
    --out-bg: #2563eb;
    --out-text: #ffffff;
    --ok: #16a34a;
    --warn: #d97706;
    --err: #dc2626;
    --chip: #dbeafe;
    --chip-text: #1e40af;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f1216;
      --panel: #161b22;
      --border: #2a313c;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --in-bg: #212832;
      --out-bg: #2563eb;
      --out-text: #ffffff;
      --chip: #1e3a5f;
      --chip-text: #93c5fd;
    }
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Noto Sans CJK SC", sans-serif; background: var(--bg); color: var(--text); }
  body { display: flex; flex-direction: column; }
  header {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 10px 16px; background: var(--panel); border-bottom: 1px solid var(--border); flex-wrap: wrap;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 15px; }
  .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--warn); flex: none; }
  .dot.ready { background: var(--ok); }
  .dot.error { background: var(--err); }
  .status-meta { font-size: 12px; color: var(--muted); font-weight: 400; }
  .actions { display: flex; gap: 8px; }
  button {
    border: 1px solid var(--border); background: var(--panel); color: var(--text);
    padding: 6px 11px; border-radius: 7px; font-size: 12.5px; cursor: pointer;
  }
  button:hover { border-color: var(--accent); }
  button.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
  button.primary:hover { background: var(--accent-hover); }
  button.danger { color: var(--err); }
  button:disabled { opacity: 0.55; cursor: not-allowed; }
  .banner {
    display: none; padding: 8px 16px; background: #fee2e2; color: #991b1b; font-size: 13px; border-bottom: 1px solid #fecaca;
  }
  .banner.show { display: block; }
  main { flex: 1; display: grid; grid-template-columns: 300px 1fr; min-height: 0; }
  .sidebar {
    background: var(--panel); border-right: 1px solid var(--border); display: flex; flex-direction: column; min-height: 0;
  }
  .search-box { padding: 10px; border-bottom: 1px solid var(--border); display: flex; gap: 6px; }
  .search-box input {
    flex: 1; padding: 7px 10px; border-radius: 7px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font-size: 13px; outline: none;
  }
  .conv-list { flex: 1; overflow-y: auto; }
  .conv-item {
    padding: 11px 13px; border-bottom: 1px solid var(--border); cursor: pointer; display: flex; flex-direction: column; gap: 4px;
  }
  .conv-item:hover { background: var(--bg); }
  .conv-item.active { background: var(--chip); }
  .conv-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
  .conv-peer { font-weight: 600; font-size: 13.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .conv-time { font-size: 11px; color: var(--muted); flex: none; }
  .conv-preview { font-size: 12.5px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: flex; justify-content: space-between; gap: 6px; }
  .badge {
    background: var(--accent); color: #fff; font-size: 11px; padding: 1px 6px; border-radius: 10px; flex: none;
  }
  .chat { display: flex; flex-direction: column; min-height: 0; background: var(--bg); }
  .chat-head {
    padding: 10px 16px; background: var(--panel); border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
  }
  .chat-title { font-weight: 600; font-size: 14px; }
  .msg-list { flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 10px; }
  .empty { margin: auto; color: var(--muted); font-size: 13.5px; text-align: center; padding: 24px; }
  .msg-row { display: flex; flex-direction: column; max-width: min(76%, 620px); }
  .msg-row.in { align-self: flex-start; }
  .msg-row.out { align-self: flex-end; align-items: flex-end; }
  .bubble {
    padding: 9px 12px; border-radius: 12px; font-size: 13.5px; line-height: 1.5; white-space: pre-wrap; word-break: break-word;
    background: var(--in-bg); color: var(--text);
  }
  .msg-row.out .bubble { background: var(--out-bg); color: var(--out-text); }
  .msg-meta {
    margin-top: 3px; font-size: 11px; color: var(--muted); display: flex; gap: 8px; align-items: center; flex-wrap: wrap;
  }
  .otp-btn {
    padding: 2px 7px; font-size: 11px; border-radius: 5px; background: var(--chip); color: var(--chip-text); border: none; cursor: pointer;
  }
  .del-link { background: none; border: none; color: var(--muted); font-size: 11px; padding: 0; cursor: pointer; }
  .del-link:hover { color: var(--err); }
  .meta-toggle { background: none; border: none; color: var(--muted); font-size: 11px; padding: 0; cursor: pointer; }
  .meta-toggle:hover { color: var(--accent); }
  .meta-panel {
    display: none; margin-top: 5px; padding: 7px 10px; border-radius: 8px;
    background: var(--panel); border: 1px solid var(--border);
    font-size: 11.5px; color: var(--muted); width: 100%;
    grid-template-columns: auto 1fr; gap: 3px 10px;
  }
  .meta-panel.open { display: grid; }
  .meta-k { color: var(--muted); white-space: nowrap; }
  .meta-v { color: var(--text); word-break: break-all; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
  .err-tag { color: var(--err); font-weight: 500; }
  .noack-tag {
    background: #fef3c7; color: #92400e; padding: 1px 6px; border-radius: 5px; font-size: 10.5px; font-weight: 600;
  }
  .nack-tag {
    background: #fee2e2; color: #991b1b; padding: 1px 6px; border-radius: 5px; font-size: 10.5px; font-weight: 600;
  }
  dialog {
    border: 1px solid var(--border); border-radius: 10px; background: var(--panel); color: var(--text);
    padding: 16px; width: min(560px, 94vw);
  }
  dialog::backdrop { background: rgba(0, 0, 0, 0.35); }
  .rules-list { display: flex; flex-direction: column; gap: 6px; margin: 10px 0; max-height: 50vh; overflow-y: auto; }
  .rule-row { display: flex; gap: 6px; align-items: center; }
  .rule-row input {
    flex: 1; padding: 6px 8px; border-radius: 6px; border: 1px solid var(--border);
    background: var(--bg); color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px;
  }
  .rule-row select {
    padding: 6px 6px; border-radius: 6px; border: 1px solid var(--border);
    background: var(--bg); color: var(--text); font-size: 12px;
  }
  .composer {
    padding: 12px 16px; background: var(--panel); border-top: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px;
  }
  .composer-row { display: flex; gap: 8px; align-items: flex-end; }
  .to-input {
    width: 220px; padding: 7px 10px; border-radius: 7px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font-size: 13px;
  }
  textarea {
    flex: 1; resize: none; min-height: 44px; max-height: 160px; padding: 8px 10px;
    border-radius: 8px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font: inherit; font-size: 13.5px;
  }
  .hint { font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between; }
  .toast {
    position: fixed; bottom: 18px; left: 50%; transform: translateX(-50%);
    background: #111827; color: #fff; padding: 8px 14px; border-radius: 8px; font-size: 13px; opacity: 0; pointer-events: none; transition: opacity .18s;
  }
  .toast.show { opacity: 0.94; }
  @media (max-width: 720px) {
    main { grid-template-columns: 1fr; grid-template-rows: 220px 1fr; }
    .sidebar { border-right: none; border-bottom: 1px solid var(--border); }
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span id="statusDot" class="dot"></span>
    <span>L850 SMS</span>
    <span id="statusMeta" class="status-meta">Loading...</span>
  </div>
  <div class="actions">
    <select id="simFilter" title="Filter by SIM card" style="padding:5px 8px;border-radius:7px;border:1px solid var(--border);background:var(--panel);color:var(--text);font-size:12.5px">
      <option value="">All SIMs</option>
    </select>
    <button id="editSimBtn" title="Rename active SIM or set number" style="display:none">SIM note</button>
    <button id="alertsBtn" title="Toggle browser notifications">Alerts: off</button>
    <button id="rulesBtn" title="Configure SMS filter rules">Rules</button>
    <button id="importBtn" title="Read-only import from SIM card (does not delete)">Import SIM</button>
    <button id="reinitBtn">Reinit</button>
  </div>
</header>
<div id="errBanner" class="banner"></div>

<main>
  <aside class="sidebar">
    <div class="search-box">
      <input id="searchInput" type="search" placeholder="Search number or text...">
      <button id="newBtn" class="primary">New</button>
    </div>
    <div id="convList" class="conv-list"></div>
  </aside>

  <section class="chat">
    <div class="chat-head">
      <span id="chatTitle" class="chat-title">Select a conversation or click New</span>
      <button id="delConvBtn" class="danger" style="display:none">Delete thread</button>
    </div>
    <div id="msgList" class="msg-list">
      <div class="empty">Incoming SMS messages are stored in local SQLite, not on the SIM card.</div>
    </div>
    <div class="composer">
      <div id="toRow" style="display:none">
        <input id="toInput" class="to-input" type="tel" placeholder="Recipient, e.g. +15551234567">
      </div>
      <div class="composer-row">
        <textarea id="bodyInput" placeholder="Type SMS (Ctrl+Enter to send)"></textarea>
        <button id="sendBtn" class="primary" style="height:44px;padding:0 18px">Send</button>
      </div>
      <div class="hint">
        <span id="charHint">0 chars</span>
        <span>ASCII uses Text mode; Unicode/long SMS uses UCS-2 PDU</span>
      </div>
    </div>
  </section>
</main>
<div id="toast" class="toast"></div>
<dialog id="rulesDialog">
  <div style="font-weight:600;margin-bottom:4px">SMS filter rules</div>
  <div style="font-size:12px;color:var(--muted)">First matching rule wins. Digits/<code>+</code> prefix matches sender; other text matches body substring (or use <code>num:</code> / <code>kw:</code>). Note: <code>0x27</code> ACK is live-verified; carrier handling of <code>0x26</code>/<code>0x28</code> is untested.</div>
  <div id="rulesList" class="rules-list"></div>
  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:8px">
    <button id="addRuleBtn" type="button">+ Add rule</button>
    <div style="display:flex;gap:8px">
      <button id="rulesCancelBtn" type="button">Cancel</button>
      <button id="rulesSaveBtn" type="button" class="primary">Save</button>
    </div>
  </div>
</dialog>

<script>
const $ = id => document.getElementById(id);
let activePeer = null;
let composingNew = false;
let lastConvSig = "";
let activeSimFilter = "";
let currentSimIccid = "";
let simListCache = [];
const lastMsgSig = {};
const seenConvIds = new Set();
let seenInit = false;
let alertsEnabled = localStorage.getItem("l850_alerts") === "1";

function updateAlertsBtn() {
  const btn = $("alertsBtn");
  if (!("Notification" in window)) {
    btn.style.display = "none";
    return;
  }
  const on = alertsEnabled && Notification.permission === "granted";
  btn.textContent = on ? "Alerts: on" : "Alerts: off";
}

function updateTitleUnread(items) {
  let total = 0;
  for (const c of items) total += (c.unread || 0);
  document.title = total > 0 ? `(${total}) L850 SMS` : "L850 SMS";
}

function notifyNewIncoming(items) {
  if (!seenInit) {
    for (const c of items) seenConvIds.add(c.id);
    seenInit = true;
    return;
  }
  const fresh = [];
  for (const c of items) {
    if (seenConvIds.has(c.id)) continue;
    seenConvIds.add(c.id);
    if (c.direction === "in" && c.unread > 0) fresh.push(c);
  }
  if (!alertsEnabled || !("Notification" in window) || Notification.permission !== "granted") return;
  for (const c of fresh) {
    if (!document.hidden && c.peer === activePeer && !composingNew) continue;
    const simTag = c.sim_label || (c.sim_id ? `SIM ···${c.sim_id.slice(-4)}` : "");
    const title = simTag ? `SMS from ${c.peer} · ${simTag}` : `SMS from ${c.peer}`;
    const body = (c.body || "").replace(/\s+/g, " ").slice(0, 140);
    const n = new Notification(title, { body, tag: `l850-${c.id}` });
    n.onclick = () => {
      window.focus();
      if (c.sim_id && activeSimFilter && activeSimFilter !== c.sim_id) {
        activeSimFilter = "";
        $("simFilter").value = "";
      }
      openConv(c.peer);
      n.close();
    };
  }
}

function simDisplay(iccid, label, msisdn) {
  if (label && msisdn) return `${label} (${msisdn})`;
  if (label) return label;
  if (msisdn) return msisdn;
  if (iccid) return `SIM ···${iccid.slice(-4)}`;
  return "Unknown SIM";
}

function toast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove("show"), 2200);
}

function fmtEpoch(sec) {
  if (!sec) return "";
  const d = new Date(sec * 1000);
  const p = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function buildMetaPanel(m) {
  const panel = document.createElement("div");
  panel.className = "meta-panel";
  const rows = [
    ["ID", `#${m.id}`],
    ["Direction", m.direction === "out" ? "Outgoing" : "Incoming"],
    ["Status", m.status || ""],
    ["Peer", m.peer || ""],
    ["SIM", m.sim_id ? `${simDisplay(m.sim_id, m.sim_label, m.sim_msisdn)} (${m.sim_id})` : ""],
    ["SMSC", m.smsc || ""],
    ["SMS time", m.sms_time || ""],
    ["Recorded", fmtEpoch(m.created_at)],
    ["Encoding", m.enc ? (m.dcs ? `${m.enc} (DCS ${m.dcs})` : m.enc) : (m.dcs ? `DCS ${m.dcs}` : "")],
    ["Parts", m.parts > 1 ? String(m.parts) : ""],
    ["Ref / Handle", m.ref_id ? `#${m.ref_id}` : (m.msg_handle || "")],
    ["ACK", m.ack_status ? (m.ack_rule ? `${m.ack_status} (${m.ack_rule})` : m.ack_status) : ""],
    ["Deliveries", m.seen_count > 1 ? `${m.seen_count} (last ${fmtEpoch(m.last_seen_at)})` : ""],
    ["Error", m.error || ""],
  ];
  for (const [k, v] of rows) {
    if (!v) continue;
    const ke = document.createElement("span");
    ke.className = "meta-k";
    ke.textContent = k;
    const ve = document.createElement("span");
    ve.className = "meta-v";
    ve.textContent = v;
    panel.append(ke, ve);
  }
  return panel;
}

function fmtShortTime(s) {
  return s ? s.slice(5, 16) : "";
}

function extractOtp(text) {
  if (!text || !/(验证码|校验码|动态码|code|OTP)/i.test(text)) return null;
  const m = text.match(/(?<!\d)(\d{4,8})(?!\d)/);
  return m ? m[1] : null;
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function refreshStatus() {
  try {
    const s = await api("/api/status");
    const dot = $("statusDot");
    dot.className = "dot " + (s.state === "ready" ? "ready" : s.state === "error" ? "error" : "");
    const parts = [s.message];
    if (s.sim_iccid) parts.push(simDisplay(s.sim_iccid, s.sim_label, s.sim_msisdn));
    if (s.operator) parts.push(s.operator);
    if (s.cereg) parts.push(`CEREG=${s.cereg}`);
    if (s.creg) parts.push(`CREG=${s.creg}`);
    if (s.csca) parts.push(`SMSC ${s.csca}`);
    currentSimIccid = s.sim_iccid || "";
    $("editSimBtn").style.display = currentSimIccid ? "inline-block" : "none";
    $("statusMeta").textContent = parts.filter(Boolean).join(" · ");
    const banner = $("errBanner");
    if (s.state === "error") {
      banner.textContent = s.message;
      banner.classList.add("show");
    } else {
      banner.classList.remove("show");
    }
  } catch {
    $("statusDot").className = "dot error";
    $("statusMeta").textContent = "Backend unreachable";
  }
}

async function refreshSims() {
  try {
    const data = await api("/api/sims");
    simListCache = data.items || [];
    const sel = $("simFilter");
    const sig = JSON.stringify(simListCache.map(s => [s.iccid, s.label, s.msisdn, s.message_count]));
    if (sig === refreshSims._sig) return;
    refreshSims._sig = sig;
    sel.textContent = "";
    const allOpt = document.createElement("option");
    allOpt.value = "";
    allOpt.textContent = "All SIMs";
    sel.appendChild(allOpt);
    for (const s of simListCache) {
      const opt = document.createElement("option");
      opt.value = s.iccid;
      const cur = s.iccid === currentSimIccid ? " ●" : "";
      opt.textContent = `${simDisplay(s.iccid, s.label, s.msisdn)} (${s.message_count})${cur}`;
      sel.appendChild(opt);
    }
    sel.value = activeSimFilter;
  } catch {}
}

async function refreshConvs() {
  const qRaw = $("searchInput").value.trim();
  const q = encodeURIComponent(qRaw);
  const sim = encodeURIComponent(activeSimFilter);
  const data = await api(`/api/conversations?q=${q}&sim=${sim}`);
  if (!qRaw) {
    updateTitleUnread(data.items);
    notifyNewIncoming(data.items);
  }
  const sig = JSON.stringify(data.items.map(i => [i.peer, i.id, i.unread, i.sim_id, i.sim_label]));
  if (sig === lastConvSig && !refreshConvs._force) return;
  refreshConvs._force = false;
  lastConvSig = sig;

  const list = $("convList");
  list.textContent = "";
  if (!data.items.length) {
    const div = document.createElement("div");
    div.className = "empty";
    div.textContent = "No messages yet";
    list.appendChild(div);
    return;
  }
  for (const c of data.items) {
    const item = document.createElement("div");
    item.className = "conv-item" + (c.peer === activePeer && !composingNew ? " active" : "");
    item.onclick = () => openConv(c.peer);

    const top = document.createElement("div");
    top.className = "conv-top";
    const peer = document.createElement("span");
    peer.className = "conv-peer";
    peer.textContent = c.peer;
    const tm = document.createElement("span");
    tm.className = "conv-time";
    tm.textContent = fmtShortTime(c.sms_time);
    top.append(peer, tm);

    const prev = document.createElement("div");
    prev.className = "conv-preview";
    const txt = document.createElement("span");
    txt.textContent = (c.direction === "out" ? "Me: " : "") + c.body.replace(/\s+/g, " ");
    txt.style.overflow = "hidden";
    txt.style.textOverflow = "ellipsis";
    prev.appendChild(txt);
    if (c.unread > 0) {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = String(c.unread);
      prev.appendChild(badge);
    }
    item.append(top, prev);
    list.appendChild(item);
  }
}

async function openConv(peer) {
  activePeer = peer;
  composingNew = false;
  $("toRow").style.display = "none";
  $("chatTitle").textContent = peer;
  $("delConvBtn").style.display = "inline-block";
  refreshConvs._force = true;
  const u = new URL(window.location.href);
  u.searchParams.set("peer", peer);
  if (activeSimFilter) u.searchParams.set("sim", activeSimFilter);
  else u.searchParams.delete("sim");
  history.replaceState(null, "", u.pathname + u.search);

  const data = await api(`/api/messages?peer=${encodeURIComponent(peer)}&sim=${encodeURIComponent(activeSimFilter)}`);
  lastMsgSig[peer] = data.items.length ? `${activeSimFilter}:${data.items.length}:${data.items[data.items.length - 1].id}` : `${activeSimFilter}:0`;
  const box = $("msgList");
  box.textContent = "";
  for (const m of data.items) {
    const row = document.createElement("div");
    row.className = "msg-row " + (m.direction === "out" ? "out" : "in");

    const bubble = document.createElement("div");
    bubble.className = "bubble";
    bubble.textContent = m.body;

    const meta = document.createElement("div");
    meta.className = "msg-meta";
    const ts = document.createElement("span");
    ts.textContent = m.sms_time || "";
    meta.appendChild(ts);

    if (m.sim_id && !activeSimFilter && simListCache.length > 1) {
      const st = document.createElement("span");
      st.textContent = simDisplay(m.sim_id, m.sim_label, m.sim_msisdn);
      meta.appendChild(st);
    }

    if (m.direction === "in" && (m.ack_status === "suppressed" || m.ack_status === "nack_busy" || m.ack_status === "nack_fail")) {
      const na = document.createElement("span");
      const label = m.ack_status === "nack_busy" ? "BUSY 0x26" : (m.ack_status === "nack_fail" ? "FAIL 0x28" : "NO-ACK");
      na.className = m.ack_status === "suppressed" ? "noack-tag" : "nack-tag";
      na.textContent = m.ack_rule ? `${label} (${m.ack_rule})` : label;
      meta.appendChild(na);
    }

    if (m.direction === "out" && m.status === "failed") {
      const er = document.createElement("span");
      er.className = "err-tag";
      er.textContent = "Failed: " + (m.error || "");
      meta.appendChild(er);
    } else if (m.direction === "out" && m.ref_id) {
      const rf = document.createElement("span");
      rf.textContent = `Sent #${m.ref_id}`;
      meta.appendChild(rf);
    }

    const otp = m.direction === "in" ? extractOtp(m.body) : null;
    if (otp) {
      const ob = document.createElement("button");
      ob.className = "otp-btn";
      ob.textContent = `Copy code ${otp}`;
      ob.onclick = async () => {
        try {
          await navigator.clipboard.writeText(otp);
          toast(`Copied ${otp}`);
        } catch {
          toast(`Code: ${otp}`);
        }
      };
      meta.appendChild(ob);
    }

    const metaPanel = buildMetaPanel(m);
    const det = document.createElement("button");
    det.className = "meta-toggle";
    det.textContent = "Details";
    det.onclick = () => metaPanel.classList.toggle("open");
    meta.appendChild(det);

    const del = document.createElement("button");
    del.className = "del-link";
    del.textContent = "Delete";
    del.onclick = async () => {
      await api(`/api/messages/${m.id}`, { method: "DELETE" });
      refreshConvs._force = true;
      await openConv(peer);
      await refreshConvs();
    };
    meta.appendChild(del);

    row.append(bubble, meta, metaPanel);
    box.appendChild(row);
  }
  box.scrollTop = box.scrollHeight;
  await refreshConvs();
}

function startNew() {
  composingNew = true;
  activePeer = null;
  $("toRow").style.display = "block";
  $("chatTitle").textContent = "New SMS";
  $("delConvBtn").style.display = "none";
  $("msgList").textContent = "";
  const e = document.createElement("div");
  e.className = "empty";
  e.textContent = "Enter recipient and message to send.";
  $("msgList").appendChild(e);
  $("toInput").focus();
  refreshConvs._force = true;
  refreshConvs();
}

async function doSend() {
  const to = composingNew ? $("toInput").value.trim() : activePeer;
  const text = $("bodyInput").value;
  if (!to) return toast("Enter recipient number");
  if (!text.trim()) return toast("Enter message body");
  const btn = $("sendBtn");
  btn.disabled = true;
  btn.textContent = "Sending...";
  try {
    await api("/api/send", { method: "POST", body: JSON.stringify({ to, text }) });
    $("bodyInput").value = "";
    updateCharHint();
    toast("Sent");
    refreshConvs._force = true;
    await openConv(to);
  } catch (e) {
    toast("Send failed: " + e.message);
    if (to) await openConv(to).catch(() => {});
  } finally {
    btn.disabled = false;
    btn.textContent = "Send";
  }
}

function updateCharHint() {
  const t = $("bodyInput").value;
  const ascii = [...t].every(ch => (ch.charCodeAt(0) >= 32 && ch.charCodeAt(0) <= 126) || ch === "\n" || ch === "\r");
  const mode = t.length ? (ascii && t.length <= 160 ? "Text" : "UCS-2 PDU") : "—";
  let parts = "";
  if (!ascii && t.length > 70) parts = ` (${Math.ceil(t.length / 67)} parts)`;
  else if (ascii && t.length > 160) parts = " (multipart PDU)";
  $("charHint").textContent = `${t.length} chars · ${mode}${parts}`;
}

$("newBtn").onclick = startNew;
$("sendBtn").onclick = doSend;
$("bodyInput").addEventListener("input", updateCharHint);
$("bodyInput").addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    doSend();
  }
});
$("searchInput").addEventListener("input", () => { refreshConvs._force = true; refreshConvs(); });
$("simFilter").addEventListener("change", () => {
  activeSimFilter = $("simFilter").value;
  refreshConvs._force = true;
  if (activePeer) openConv(activePeer);
  else refreshConvs();
});
$("editSimBtn").onclick = async () => {
  if (!currentSimIccid) return;
  const cur = simListCache.find(s => s.iccid === currentSimIccid) || {};
  const label = prompt(`Label for SIM ${currentSimIccid} (leave blank to keep):`, cur.label || "");
  if (label === null) return;
  const msisdn = prompt(`Phone number note for SIM ${currentSimIccid} (optional):`, cur.msisdn || "");
  if (msisdn === null) return;
  try {
    await api("/api/sims", {
      method: "POST",
      body: JSON.stringify({ iccid: currentSimIccid, label, msisdn }),
    });
    refreshSims._sig = "";
    toast("SIM note saved");
    await Promise.all([refreshStatus(), refreshSims(), refreshConvs()]);
  } catch (e) {
    toast("Failed: " + e.message);
  }
};
$("delConvBtn").onclick = async () => {
  if (!activePeer || !confirm(`Delete local thread with ${activePeer}?`)) return;
  await api(`/api/conversations?peer=${encodeURIComponent(activePeer)}&sim=${encodeURIComponent(activeSimFilter)}`, { method: "DELETE" });
  activePeer = null;
  refreshConvs._force = true;
  $("chatTitle").textContent = "Select a conversation or click New";
  $("delConvBtn").style.display = "none";
  $("msgList").textContent = "";
  await refreshConvs();
};
const RULE_ACTION_OPTS = [
  ["noack", "NO-ACK (save, skip ACK)"],
  ["ack", "ACK (save, normal 0x27)"],
  ["busy", "BUSY (save, reply 0x26)"],
  ["fail", "FAIL (save, reply 0x28)"],
  ["drop", "DROP (discard, skip ACK)"],
  ["drop-ack", "DROP+ACK (discard, 0x27)"],
];
let ruleComments = [];

function addRuleRow(action = "noack", pattern = "") {
  const row = document.createElement("div");
  row.className = "rule-row";
  const inp = document.createElement("input");
  inp.type = "text";
  inp.placeholder = "1068, +1555, or kw:code";
  inp.value = pattern;
  const sel = document.createElement("select");
  for (const [val, text] of RULE_ACTION_OPTS) {
    const opt = document.createElement("option");
    opt.value = val;
    opt.textContent = text;
    if (val === action) opt.selected = true;
    sel.appendChild(opt);
  }
  const del = document.createElement("button");
  del.type = "button";
  del.textContent = "×";
  del.title = "Remove rule";
  del.onclick = () => row.remove();
  row.append(inp, sel, del);
  $("rulesList").appendChild(row);
}

$("addRuleBtn").onclick = () => addRuleRow("noack", "");
$("rulesBtn").onclick = async () => {
  try {
    const data = await api("/api/rules");
    const list = $("rulesList");
    list.textContent = "";
    ruleComments = [];
    const valid = new Set(RULE_ACTION_OPTS.map(x => x[0]));
    for (const raw of (data.rules || "").split(/\r?\n/)) {
      const line = raw.trim();
      if (!line) continue;
      if (line.startsWith("#")) { ruleComments.push(line); continue; }
      let action = "noack", pattern = line;
      const bar = line.indexOf("|");
      if (bar >= 0) {
        const head = line.slice(0, bar).trim().toLowerCase();
        if (valid.has(head)) {
          action = head;
          pattern = line.slice(bar + 1).trim();
        }
      }
      if (pattern) addRuleRow(action, pattern);
    }
    if (!list.children.length) addRuleRow("noack", "");
    $("rulesDialog").showModal();
  } catch (e) {
    toast("Failed to load rules: " + e.message);
  }
};
$("rulesCancelBtn").onclick = () => $("rulesDialog").close();
$("rulesSaveBtn").onclick = async () => {
  try {
    const lines = [...ruleComments];
    for (const row of $("rulesList").querySelectorAll(".rule-row")) {
      const pat = row.querySelector("input").value.trim();
      const act = row.querySelector("select").value;
      if (!pat) continue;
      lines.push(act === "noack" ? pat : `${act} | ${pat}`);
    }
    await api("/api/rules", { method: "POST", body: JSON.stringify({ rules: lines.join("\n") }) });
    $("rulesDialog").close();
    toast("Rules saved");
  } catch (e) {
    toast("Failed to save rules: " + e.message);
  }
};
$("importBtn").onclick = async () => {
  try {
    const r = await api("/api/import-sim", { method: "POST" });
    toast(`Imported ${r.imported} new message(s) (SIM untouched)`);
    refreshConvs._force = true;
    await refreshConvs();
  } catch (e) {
    toast("Import failed: " + e.message);
  }
};
$("reinitBtn").onclick = async () => {
  await api("/api/reinit", { method: "POST" });
  toast("Reinitialization triggered");
  setTimeout(refreshStatus, 1000);
};

async function openConvSilent(peer) {
  const data = await api(`/api/messages?peer=${encodeURIComponent(peer)}&sim=${encodeURIComponent(activeSimFilter)}`);
  const sig = data.items.length ? `${activeSimFilter}:${data.items.length}:${data.items[data.items.length - 1].id}` : `${activeSimFilter}:0`;
  if (lastMsgSig[peer] === sig) return;
  await openConv(peer);
}

async function tick() {
  await Promise.allSettled([
    refreshStatus(),
    refreshSims(),
    refreshConvs(),
    activePeer && !composingNew ? openConvSilent(activePeer) : Promise.resolve(),
  ]);
}

$("alertsBtn").onclick = async () => {
  if (!("Notification" in window)) return;
  if (alertsEnabled && Notification.permission === "granted") {
    alertsEnabled = false;
    localStorage.setItem("l850_alerts", "0");
    updateAlertsBtn();
    toast("Browser alerts disabled");
    return;
  }
  let perm = Notification.permission;
  if (perm === "default") perm = await Notification.requestPermission();
  if (perm === "granted") {
    alertsEnabled = true;
    localStorage.setItem("l850_alerts", "1");
    toast("Browser alerts enabled");
  } else {
    alertsEnabled = false;
    localStorage.setItem("l850_alerts", "0");
    toast("Notification permission denied");
  }
  updateAlertsBtn();
};

const initParams = new URLSearchParams(window.location.search);
const initPeer = initParams.get("peer");
const initSim = initParams.get("sim");
if (initSim) activeSimFilter = initSim;
updateAlertsBtn();
tick().then(() => {
  if (initSim) $("simFilter").value = initSim;
  if (initPeer) openConv(initPeer);
});
if ("EventSource" in window) {
  const es = new EventSource("/api/events");
  es.onmessage = ev => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === "sms") {
        refreshConvs();
        if (activePeer && !composingNew && msg.peer === activePeer) openConvSilent(activePeer);
      } else if (msg.type === "status") {
        refreshStatus();
        refreshSims();
      }
    } catch {}
  };
}
setInterval(tick, 30000);
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# HTTP server (loopback only, Origin/Host checked)
# ---------------------------------------------------------------------------

def make_handler(store, modem, allowed_hosts):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            if args and str(args[1]).startswith(("4", "5")):
                log.warning("HTTP %s", fmt % args)

        def _check_origin(self):
            host = self.headers.get("Host", "").lower()
            if host and host not in allowed_hosts:
                self._json({"error": "Forbidden host"}, HTTPStatus.FORBIDDEN)
                return False
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc.lower() not in allowed_hosts:
                self._json({"error": "Forbidden origin"}, HTTPStatus.FORBIDDEN)
                return False
            return True

        def _json(self, obj, status=HTTPStatus.OK):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 65536:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_HEAD(self):
            if not self._check_origin():
                return
            if urlparse(self.path).path == "/":
                body = INDEX_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
            else:
                self.send_response(HTTPStatus.NOT_FOUND)
                self.end_headers()

        def do_GET(self):
            if not self._check_origin():
                return
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/":
                body = INDEX_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
            elif parsed.path == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.end_headers()
            elif parsed.path == "/api/status":
                self._json(modem.get_status())
            elif parsed.path == "/api/sims":
                self._json({"items": store.list_sims()})
            elif parsed.path == "/api/rules":
                self._json({"rules": store.get_setting("no_ack_rules", "")})
            elif parsed.path == "/api/conversations":
                self._json({"items": store.list_conversations(qs.get("q", [""])[0], qs.get("sim", [""])[0])})
            elif parsed.path == "/api/messages":
                peer = qs.get("peer", [""])[0]
                if not peer:
                    self._json({"error": "missing peer"}, HTTPStatus.BAD_REQUEST)
                    return
                self._json({"items": store.list_messages(peer, qs.get("sim", [""])[0])})
            elif parsed.path == "/api/events":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()
                q = modem.events.subscribe()
                try:
                    self.wfile.write(b": connected\n\n")
                    self.wfile.flush()
                    while not modem.stop_event.is_set():
                        try:
                            payload = q.get(timeout=20.0)
                            self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    modem.events.unsubscribe(q)
            else:
                self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self):
            if not self._check_origin():
                return
            parsed = urlparse(self.path)
            try:
                if parsed.path == "/api/send":
                    data = self._read_json()
                    msg = modem.send_sms(str(data.get("to", "")), str(data.get("text", "")))
                    self._json({"ok": True, "item": msg})
                elif parsed.path == "/api/sims":
                    data = self._read_json()
                    item = store.update_sim_meta(
                        str(data.get("iccid", "")),
                        label=data.get("label") if "label" in data else None,
                        msisdn=data.get("msisdn") if "msisdn" in data else None,
                    )
                    self._json({"ok": True, "item": item})
                elif parsed.path == "/api/import-sim":
                    self._json({"ok": True, "imported": modem.import_sim_sms()})
                elif parsed.path == "/api/rules":
                    data = self._read_json()
                    rules = str(data.get("rules", ""))[:16384]
                    store.set_setting("no_ack_rules", rules)
                    self._json({"ok": True, "rules": rules})
                elif parsed.path == "/api/reinit":
                    modem.trigger_reinit()
                    self._json({"ok": True})
                else:
                    self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            except ValueError as e:
                self._json({"error": str(e)}, HTTPStatus.BAD_REQUEST)
            except Exception as e:
                self._json({"error": str(e)}, HTTPStatus.INTERNAL_SERVER_ERROR)

        def do_DELETE(self):
            if not self._check_origin():
                return
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path.startswith("/api/messages/"):
                try:
                    msg_id = int(parsed.path.rsplit("/", 1)[1])
                except ValueError:
                    self._json({"error": "invalid id"}, HTTPStatus.BAD_REQUEST)
                    return
                self._json({"ok": True, "deleted": store.delete_message(msg_id)})
            elif parsed.path == "/api/conversations":
                peer = qs.get("peer", [""])[0]
                if not peer:
                    self._json({"error": "missing peer"}, HTTPStatus.BAD_REQUEST)
                    return
                self._json({"ok": True, "deleted": store.delete_conversation(peer, qs.get("sim", [""])[0])})
            else:
                self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    return Handler


# ---------------------------------------------------------------------------
# Built-in self-test (synthetic fixtures only, no hardware or root required)
# ---------------------------------------------------------------------------

def _build_synthetic_deliver_pdu(smsc_digits, sender_digits, scts_bytes, text):
    smsc_bcd = encode_semi_octets(smsc_digits)
    smsc = bytes([1 + len(smsc_bcd), 0x91]) + smsc_bcd
    oa_bcd = encode_semi_octets(sender_digits)
    ud = text.encode("utf-16-be")
    header = bytes([0x04, len(sender_digits), 0xA1]) + oa_bcd + bytes([0x00, 0x08]) + scts_bytes + bytes([len(ud)])
    return smsc + header + ud


def _build_rpc_frame(code, txid, body):
    total = 16 + len(body)
    return struct.pack("<L", total) + asn_int4(total) + asn_int4(code) + struct.pack(">L", txid) + body


def run_self_test():
    import tempfile
    import urllib.request

    # 1. Async RPC response vs async_ack classification
    ack_frame = _build_rpc_frame(2000, 0x11000101, asn_int4(0))
    assert parse_rpc_frame(ack_frame)["type"] == "async_ack"
    rsp_body = asn_int4(0x11000101) + asn_int4(0) + asn_int4(1) + asn_int4(2)
    rsp_frame = _build_rpc_frame(RPC_FCC_QUERY, 0x11000101, rsp_body)
    parsed_rsp = parse_rpc_frame(rsp_frame)
    assert parsed_rsp["type"] == "response"
    assert extract_all_ints(parsed_rsp["body"]) == [0, 1, 2], extract_all_ints(parsed_rsp["body"])
    print("[PASS] RPC async_ack vs async response parsing")

    # 2. Synthetic UtaMsSmsIncomingIndCb (0x32) decode with fixed-length padding
    sample_text = "Your verification code is 123456. 测试短信"
    pdu = _build_synthetic_deliver_pdu(
        "15550000000",
        "15550000123",
        bytes([0x62, 0x21, 0x52, 0x51, 0x70, 0x60, 0x23]),  # 2026-12-25 15:07:06 +08:00
        sample_text,
    )
    padded_buf = pdu + b"\x00" * (176 - len(pdu))
    ind_body = (
        b"\x02\x01\x00"
        + asn_int4(1)
        + b"\x55\x81\xb0"
        + asn_int4(len(padded_buf))
        + asn_int4(0)
        + padded_buf
        + b"\x02\x01\x42"
        + asn_int4(3)
        + b"\x02\x02\x00\x00"
        + asn_int4(0)
        + b"\x02\x01\xe9"
        + asn_int4(0)
    )
    ind_frame = _build_rpc_frame(UNSOL_SMS_INCOMING, 0, ind_body)
    info = parse_sms_incoming_ind(ind_frame)
    assert info["sender"] == "15550000123", info
    assert info["smsc"] == "+15550000000", info
    assert info["time"] == "2026-12-25 15:07:06 +08:00", info
    assert info["text"] == sample_text, repr(info["text"])
    assert info["tpdu_len"] == 0x42, info
    assert info["tipd"] == 0xE9, info
    ack_body = build_sms_incoming_ack_body(info["tipd"], sim_id=info["sim_id"], result=0x27)
    # Full WinIhvRil 0x36 length after LE32 prefix = 16 + 220(body) = 236 (0xEC); 240 total bytes on wire
    assert len(ack_body) == 220, len(ack_body)
    assert ack_body[:9] == asn_int4(0x11000100) + b"\x02\x01\x00"
    assert ack_body[9:24] == b"\x55\x81\xb0" + asn_int4(0xB2) + asn_int4(0x02)
    assert ack_body[-18:] == b"\x02\x01\x00" + asn_int4(0x27) + b"\x02\x01\xe9" + asn_int4(0)
    # Verify 0x806 ACK response with sync txid=0x11000100 parses as response [0]
    ack_rx = struct.pack("<L", 22) + asn_int4(22) + asn_int4(0x806) + struct.pack(">L", 0x11000100) + asn_int4(0)
    ack_parsed = parse_rpc_frame(ack_rx)
    assert ack_parsed["type"] == "response" and ack_parsed["code"] == 0x806
    assert extract_all_ints(ack_parsed["body"]) == [0]
    print("[PASS] Synthetic UtaMsSmsIncomingIndCb (0x32) decode & WinIhvRil 0x36 ACK payload")

    # 2b. Filter rule matching with per-rule actions
    sample_rules = (
        "# comment\n"
        "ack | 15550099\n"
        "155500\n"
        "busy | +1999\n"
        "fail | kw:failtest\n"
        "drop | kw:spam\n"
        "drop-ack | num:10086\n"
        "kw:verification\n"
    )
    assert match_sms_rule(sample_rules, "15550099999", "hi") == ("ack", "ack | 15550099")
    assert match_sms_rule(sample_rules, "15550000123", "hi") == ("noack", "155500")
    assert match_sms_rule(sample_rules, "+19991234", "hi") == ("busy", "busy | +1999")
    assert match_sms_rule(sample_rules, "12345", "FAILTEST msg") == ("fail", "fail | kw:failtest")
    assert match_sms_rule(sample_rules, "12345", "hot spam deal") == ("drop", "drop | kw:spam")
    assert match_sms_rule(sample_rules, "10086", "hello") == ("drop-ack", "drop-ack | num:10086")
    assert match_sms_rule(sample_rules, "12345", "Your VERIFICATION code") == ("noack", "kw:verification")
    assert match_sms_rule(sample_rules, "12345", "hello") == ("", "")
    assert match_sms_rule("foo | bar", "12345", "foo | bar") == ("noack", "foo | bar")
    print("[PASS] SMS filter rule matching & actions")

    # 3. UCS-2 SMS-SUBMIT encode (single & multipart with surrogate-safe split)
    single = encode_ucs2_submit_pdus("+15551234567", "Hello 你好")
    assert len(single) == 1
    assert single[0][0] == len(bytes.fromhex(single[0][1])) - 1
    multi = encode_ucs2_submit_pdus("15551234567", "Long: " + ("中" * 80) + "😀")
    assert len(multi) == 2
    for tpdu_len, pdu_hex in multi:
        assert tpdu_len == len(bytes.fromhex(pdu_hex)) - 1
    print("[PASS] UCS-2 SMS-SUBMIT single & multipart PDU encode")

    # 4. SQLite dedup + SIM tagging/filtering + out-of-order concat assembly + HTTP API smoke test
    assert parse_iccid_from_at('+CRSM: 144,0,"98000000000000000010"') == "89000000000000000001"
    assert parse_iccid_from_at("+CCID: 89000000000000000002\r\nOK") == "89000000000000000002"
    assert parse_msisdn_from_cnum('+CNUM: "Main","+15551112222",145\r\nOK') == "+15551112222"

    with tempfile.TemporaryDirectory() as td:
        st = SmsStore(os.path.join(td, "test.db"))
        sim1, sim2 = "89000000000000000001", "89000000000000000002"
        st.upsert_sim(sim1, operator="CarrierA", csca="+15550000000")
        st.upsert_sim(sim2, operator="CarrierB")
        st.update_sim_meta(sim1, label="Primary", msisdn="+15550001111")
        st.set_setting("no_ack_rules", "155500")
        assert st.get_setting("no_ack_rules") == "155500"
        ok1, m1 = st.save_incoming(
            info["sender"], info["text"], info["time"], info["smsc"],
            sim_id=sim1, enc=info["enc"], dcs=f"0x{info['dcs']:02x}", msg_handle="tipd=0xe9",
            ack_status="suppressed", ack_rule="155500",
        )
        ok2, _ = st.save_incoming(
            info["sender"], info["text"], info["time"], info["smsc"],
            sim_id=sim1, enc=info["enc"], dcs=f"0x{info['dcs']:02x}", msg_handle="tipd=0xe9",
            ack_status="suppressed", ack_rule="155500",
        )
        ok3, _ = st.save_incoming(info["sender"], info["text"], info["time"], info["smsc"], sim_id=sim2)
        assert ok1 is True and ok2 is False and ok3 is True
        saved_m1 = [m for m in st.list_messages(info["sender"], sim_id=sim1)][0]
        assert saved_m1["enc"] == "UCS2" and saved_m1["dcs"] == "0x08"
        assert saved_m1["msg_handle"] == "tipd=0xe9" and saved_m1["seen_count"] == 2
        assert saved_m1["ack_status"] == "suppressed" and saved_m1["ack_rule"] == "155500"
        assert st.save_incoming("10000", "part2", "2026-12-25 16:00:00 +08:00", "", concat=(7, 2, 2), sim_id=sim1)[0] is False
        p1, full = st.save_incoming("10000", "part1-", "2026-12-25 16:00:00 +08:00", "", concat=(7, 2, 1), sim_id=sim1)
        assert p1 is True and full["body"] == "part1-part2" and full["parts"] == 2
        out_m = st.save_outgoing("+15551234567", "hi", "sent", ref_id="1", sim_id=sim1, enc="TEXT", parts=1)
        assert out_m["enc"] == "TEXT" and out_m["parts"] == 1
        assert len(st.list_conversations(sim_id=sim1)) == 3
        assert len(st.list_conversations(sim_id=sim2)) == 1
        assert len(st.list_sims()) == 2
        print("[PASS] SQLite dedup, multi-SIM tracking/filtering, and concat assembly")

        class DummyModem:
            def __init__(self):
                self.events = EventHub()
                self.stop_event = threading.Event()

            def get_status(self):
                return {"state": "ready", "message": "ok", "sim_iccid": sim1, "sim_label": "Primary"}

            def trigger_reinit(self):
                pass

        dummy = DummyModem()
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(st, dummy, set()))
        server.daemon_threads = True
        port = server.server_address[1]
        server.RequestHandlerClass = make_handler(st, dummy, {f"127.0.0.1:{port}", f"localhost:{port}"})
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as r:
                assert r.status == 200 and b"L850 SMS" in r.read()
            req = urllib.request.Request(f"http://127.0.0.1:{port}/", method="HEAD")
            with urllib.request.urlopen(req) as r:
                assert r.status == 200
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sims") as r:
                payload = json.loads(r.read().decode())
                assert len(payload["items"]) == 2
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/messages?peer=10000&sim={sim1}") as r:
                payload = json.loads(r.read().decode())
                assert payload["items"][0]["body"] == "part1-part2"
            # Verify /api/events SSE pushes an SMS event instantly
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/events", timeout=3.0) as r:
                assert r.readline().strip() == b": connected"
                assert r.readline().strip() == b""
                dummy.events.publish({"type": "sms", "id": 99, "peer": "10000", "body": "ping"})
                line = r.readline().decode("utf-8").strip()
                assert line.startswith("data: ") and json.loads(line[6:])["id"] == 99
            dummy.stop_event.set()
            print("[PASS] Loopback Web UI, HEAD, /api/sims, /api/events SSE, & JSON API smoke test")
        finally:
            dummy.stop_event.set()
            server.shutdown()
            server.server_close()

    print("ALL SELF-TESTS PASSED")


def main():
    if "--self-test" in sys.argv:
        run_self_test()
        return

    store = SmsStore(DB_PATH)
    modem = ModemService(store, RPC_DEV, AT_DEV)

    allowed_hosts = {f"{BIND_HOST}:{BIND_PORT}"}
    if BIND_HOST == "127.0.0.1":
        allowed_hosts.add(f"localhost:{BIND_PORT}")

    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), make_handler(store, modem, allowed_hosts))
    server.daemon_threads = True
    modem_thread = threading.Thread(target=modem.run_loop, name="modem-loop", daemon=True)
    modem_thread.start()

    def _handle_sig(signum, frame):
        log.info("Received signal %d, shutting down...", signum)
        modem.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    log.info("l850-sms Web UI listening on http://%s:%d (db=%s)", BIND_HOST, BIND_PORT, DB_PATH)
    try:
        server.serve_forever()
    finally:
        modem.stop()
        server.server_close()
        modem_thread.join(timeout=3.0)


if __name__ == "__main__":
    main()
