# l850-sms

Minimal, zero-dependency local SMS daemon, SQLite store, and Web UI for the **Fibocom L850-GL (Intel XMM7360)** LTE modem on Linux using the mainline **`iosm`** kernel driver.

No `ModemManager` fork, no out-of-tree kernel module, no Node/JS build step, and incoming SMS messages are stored in local SQLite instead of filling up the SIM card.

## Why this exists

On Linux with the mainline `iosm` driver (`/dev/wwan0xmmrpc0`, `/dev/wwan0at0`, `/dev/wwan0at1`):

1. Many laptops leave the modem's internal cellular protocol stack (CPS) turned off (`UtaMsCpsSetModeIndCb: 0, 0, 0, 0, 0`), causing `AT+COPS=?` to fail instantly with `not found` and `+XREG: ...,BAND_INVALID`. Replaying the runtime RPC calls `UtaMsCpsSetStackModeConfiguration` (`0x20`) and `UtaMsCpsSetModeReq` (`0x1F`) brings the stack up without writing NVM.
2. After `UtaMsSmsInit` (`0x30`), incoming MT-SMS messages are pushed directly over `/dev/wwan0xmmrpc0` as `UtaMsSmsIncomingIndCb` (`0x32`) containing an embedded 3GPP TS 23.040 SMS-DELIVER PDU—bypassing SIM (`SM`/`ME`) storage and AT `+CMTI`/`+CMT` indications.
3. Outgoing SMS works over `/dev/wwan0at1` via standard `AT+CMGS` (ASCII Text mode or UCS-2 multipart PDU).

## Features

- Single-file Python 3 daemon (standard library only)
- Automatic FCC unlock, base RPC init, and runtime `FUN_MODE_STACK_ON`
- Real-time receive via `UtaMsSmsIncomingIndCb` (`0x32`) into local SQLite (strict `UDL` slicing, multipart assembly, deduplication)
- Multi-SIM tracking by ICCID (`AT+CCID` / `AT+ICCID` / `EF_ICCID` via `AT+CRSM`) with optional label/number notes (`AT+CNUM` when provided by the SIM) and per-SIM filtering
- Send SMS via `/dev/wwan0at1` (plain ASCII Text mode, Unicode/Chinese & long multipart UCS-2 PDU)
- Optional read-only **Import SIM** button (never deletes messages from the SIM)
- Clean loopback-only single-page Web UI with light/dark mode, search, delete, one-click OTP copy, deep-link URLs (`?peer=...&sim=...`), tab unread count, and optional browser **Alerts**
- Optional user-level desktop notifier (`l850_sms_notify.py`) subscribed to `/api/events` (SSE push, no polling) sending clickable `notify-send` popups that open the matching SMS thread in your browser
- Host/Origin check and safe DOM rendering (`textContent` only)
- Built-in `--self-test` suite (no modem or root needed)

## Install (systemd, FHS layout)

Standard layout for a local system daemon:

- Binary: `/opt/l850-sms/l850_sms.py`
- Data: `/var/lib/l850-sms/sms.db` (managed via `StateDirectory=l850-sms`)
- Unit: `/etc/systemd/system/l850-sms.service`

```bash
sudo install -d -m 0755 -o root -g root /opt/l850-sms
sudo install -m 0755 -o root -g root l850_sms.py /opt/l850-sms/l850_sms.py
sudo install -m 0644 -o root -g root l850-sms.service /etc/systemd/system/l850-sms.service
sudo systemctl daemon-reload
sudo systemctl enable --now l850-sms.service
```

Then open `http://127.0.0.1:8787`.

> **Note:** `l850-sms.service` sets `Conflicts=ModemManager.service xmm7360.service` so two daemons never fight over `/dev/wwan0xmmrpc0`.

### Optional: clickable desktop notifications (`systemd --user`)

Runs as your desktop user (no root DBus access needed) and opens `http://127.0.0.1:8787/?peer=...&sim=...` when clicked:

```bash
sudo install -m 0755 -o root -g root l850_sms_notify.py /opt/l850-sms/l850_sms_notify.py
install -Dm 0644 l850-sms-notify.service ~/.config/systemd/user/l850-sms-notify.service
systemctl --user daemon-reload
systemctl --user enable --now l850-sms-notify.service
```

Set `L850_SMS_HIDE_BODY=1` in a user drop-in to hide SMS/OTP text in popups.

## Configuration

Override via systemd drop-in (`sudo systemctl edit l850-sms.service`) or environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `L850_SMS_BIND` | `127.0.0.1` | HTTP bind address |
| `L850_SMS_PORT` | `8787` | HTTP port |
| `L850_SMS_DB` | `/var/lib/l850-sms/sms.db` | SQLite database path |
| `L850_SMS_RPC` | `/dev/wwan0xmmrpc0` | XMMRPC control device |
| `L850_SMS_AT` | `/dev/wwan0at1` | AT command port |
| `L850_SMS_FCC_KEY` | `3df8c719` | 4-byte hex FCC unlock hash |

## Self-test

```bash
python3 l850_sms.py --self-test
```

## Known limitations

- **No voice calls:** Typical laptop M.2/PCIe L850-GL setups expose no audio channel under `iosm`.
- **S3 suspend recovery:** Some laptops drop the L850-GL into `A-CD_READY` after deep sleep (or `D3cold` if `iosm` is unloaded/removed). A full cold power-off usually restores it.
- **`UtaMsSmsIncomingSmsAck` (`0x36`):** Sends the disassembly-verified `WinIhvRil.dll` RP-ACK layout (`L(txid) B(0) S(176, align=2) B(pdu_len) L(0x27) B(tipd) L(sim_id)`), returning `0x806 [0]` and suppressing the ~32s core-network RP timer retry and subsequent gateway retries on live tests. Note that `0x26`/`0x27`/`0x28` are Intel `UtaMsSms` enum values (`0x27` = positive ACK, `0x28` = failure, `0x26` = `UTA_SMS_BUSY`), not raw 3GPP RP-Cause bytes.
- **Filter rules:** Click **Rules** in the Web UI to match sender prefixes (`1068`, `+1555`, `num:...`) or body keywords (`kw:...`) with a per-rule action: `noack` (save & skip `0x36` ACK, default), `ack` (save & normal `0x27`), `busy` (save & reply `0x26`), `fail` (save & reply `0x28`), `drop` (discard & skip ACK), or `drop-ack` (discard & reply `0x27`). First matching rule wins; plain lines without `<action> | ` default to `noack`. Note: `0x27` ACK is live-verified; over-the-air carrier behavior of `0x26`/`0x28` is untested.
- **Carrier SMS over LTE:** Networks without CS/SGs fallback (or carriers requiring IMS/VoLTE SMS) may need IMS support from the modem firmware.

## Credits

- XMM7360 RPC framing and IDs documented by [xmm7360/xmm7360-pci](https://github.com/xmm7360/xmm7360-pci).
- `FUN_MODE_STACK_ON` (`UtaMsCpsSetStackModeConfiguration` / `UtaMsCpsSetModeReq`) sequence documented by [sbtasm-cmd/xmm7360-lte](https://github.com/sbtasm-cmd/xmm7360-lte).
- Built with assistance from **Gemini Helium** and **DeepSeek V4.1 Flash** (`WinIhvRil.dll` `0x36` ACK analysis).

## License

MIT — see [LICENSE](LICENSE).
