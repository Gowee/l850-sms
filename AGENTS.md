# AGENTS.md

Guidance for maintaining `l850-sms`. Keep it simple: single-file Python 3 standard-library daemon, SQLite store, embedded Web UI, hardened systemd unit.

## Project Layout

- `l850_sms.py` — RPC/AT modem manager, 3GPP TS 23.040 PDU codec, SQLite storage, HTTP JSON API, embedded single-page Web UI, and `--self-test`.
- `l850-sms.service` — hardened systemd unit (`StateDirectory=l850-sms`, `ProtectSystem=strict`, `Conflicts=ModemManager.service xmm7360.service`).
- `.github/workflows/ci.yml` — runs `python3 l850_sms.py --self-test`.

Standard FHS deployment paths: `/opt/l850-sms/l850_sms.py`, `/var/lib/l850-sms/sms.db`, `/etc/systemd/system/l850-sms.service`.

## Hard-Won Hardware Invariants (XMM7360 / L850-GL on Linux `iosm`)

Do not break these without testing on real hardware:

1. **RPC framing (`parse_rpc_frame`):**
   - `txid == 0x11000100` → sync `response`.
   - `(txid & 0xFFFFFF00) == 0x11000100`: `code >= 2000` is `async_ack`; `code < 2000` is the actual async `response` (strip the leading echoed `txid` ASN.1 int). Misclassifying async responses causes `0x18e` (`CsiFccLockQueryReq`) timeouts.
   - Everything else → `unsolicited`.
2. **Protocol stack activation (`FUN_MODE_STACK_ON`):**
   - Many modems boot with CPS turned off (`UtaMsCpsSetModeIndCb: 0, 0, 0, 0, 0`), causing `+XREG: ...,BAND_INVALID` and instant `AT+COPS=?` `not found`.
   - Keep sending runtime-only RPCs `0x20` (`UtaMsCpsSetStackModeConfiguration`) and `0x1F` (`UtaMsCpsSetModeReq`). Do not add NVM writes.
3. **Incoming SMS path:**
   - After `UtaMsSmsInit` (`0x30`), MT-SMS arrives over `/dev/wwan0xmmrpc0` as unsolicited `0x32` (`UtaMsSmsIncomingIndCb`) with wire order `B(sim_id), L, S(SMSC+TPDU, 176), B(tpdu_len), L, H, L, B(tipd), L`. It does **not** trigger AT `+CMTI`/`+CMT` or write to SIM (`SM`/`ME`).
   - Always slice user data strictly by `UDL` (bytes for UCS-2/8-bit, `ceil(UDL*7/8)` for GSM-7) so buffer padding and trailing RPC integers never leak into message text.
   - Acknowledge each `0x32` indication from the **top-level RPC loop** (never nested inside `_rpc_send`) with `UtaMsSmsIncomingSmsAck` (`0x36`) unless suppressed by `no_ack_rules` (in which case record `ack_status='suppressed'` and `ack_rule`). The verified `WinIhvRil.dll` (`RemUtaMsSmsIncomingSmsAck`, RVA `0x2d18e0`) wire body after the raw BE32 `txid` is `L(txid) B(0) S(176, align=2) B(pdu_len) L(result) B(tipd) L(sim_id)` where `B(0)` is the non-NULL struct flag (`B(2)` when NULL), `S(176)` uses `0xb2`/`0x02` alignment padding (2 trailing zero bytes), and `result=0x27` is Intel's positive RP-ACK (`0x28` = failure, `0x26` = `UTA_SMS_BUSY`, `0x18` = fallback). Send with `is_async=False` (`txid=0x11000100`) so `parse_rpc_frame` immediately matches the modem's `0x806` response `[0]`. Do not omit `B(0)` (causes `0x806 [-5]`) or `L(txid)` (returns `0` yet leaves RP timer retries active).
4. **Outgoing SMS & SIM identification:**
   - Use `/dev/wwan0at1` (on `iosm`, `wwan0at0` is often silent). Plain ASCII ≤160 chars uses Text mode; Unicode/multipart uses UCS-2 SMS-SUBMIT PDU (split on code-unit boundaries without breaking surrogate pairs). Always restore `AT+CMGF=0` afterward.
   - Identify SIMs by `ICCID` (`AT+CCID` → `AT+ICCID` → `AT+CRSM=176,12258,0,0,10`); `AT+CNUM` is frequently unsupported by carriers and must remain optional.
5. **Never auto-reset PCIe / unload `iosm`:**
   - On some hosts, `modprobe -r iosm` or PCI `remove`/`rescan` leaves the modem stuck in `D3cold`, and S3 deep suspend can leave it in `A-CD_READY` (`EIO`). Surface clear errors instructing a cold power-off instead of automating destructive resets.

## Conventions & Safety

- **Zero external dependencies:** Python standard library only; no JS build step.
- **Database migrations:** Add new columns via idempotent `ALTER TABLE` checks inside `SmsStore.__init__` so existing SQLite databases upgrade automatically.
- **Web UI security:** Bind to `127.0.0.1` by default, validate `Host`/`Origin`, and render all dynamic data via `textContent` / DOM APIs (never `innerHTML` with message data).
- **Privacy (strict):** Never commit real phone numbers, ICCIDs, IMSIs, SMSCs, carrier names, real SMS/OTP text, raw hardware PDU captures, local usernames, hostnames, paths, or machine models. Use synthetic fixtures (`+1555...`, `890000...`, `123456`) in `--self-test`.
- **Keep it minimal:** Avoid adding frameworks, abstractions, or features not directly needed.

## Verification

Before committing or deploying:

```bash
python3 l850_sms.py --self-test
```

When deploying locally, restart the service and verify `GET /api/status` reaches `"state": "ready"` (or the expected hardware state), `HEAD /` returns `200`, and a mismatched `Host` header returns `403`.
