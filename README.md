# PhonoTrace

Traces VoIP calls from network traffic for lawful investigations. It works out who called whom, when, for how long and how often, **from metadata only**. It never records, decrypts or stores what was said, and it still works when the call is encrypted.

## Try it

```bash
pip install -r requirements.txt
python app.py --demo
```

Open http://127.0.0.1:5000 and enter the access code printed in the terminal. The demo plays about three minutes of simulated traffic, so it needs no special rights.

`python main.py` takes the same options and shows a terminal view instead.

## Use it

**A capture file**

```bash
python app.py --pcap evidence.pcapng --case-id FIR-112 --operator "Insp. Rao"
```

**Live traffic.** Needs [Npcap](https://npcap.com) and an Administrator terminal on Windows, or libpcap and root on Linux.

```bash
python app.py --list-interfaces
python app.py --live 3 --case-id FIR-112 --authority "Order 45/2026" \
    --operator "Insp. Rao" --expires 2027-01-31 --target 203.0.113.7
```

Live capture won't start without all four case details, and stops by itself when the authority expires. `--target` (repeatable) limits analysis to the addresses you are authorised to watch; everything else is discarded uninspected.

The sensor only sees traffic that passes it. To watch a network rather than one computer, connect it to a mirror (SPAN) port or tap.

## How calls are found

| What is visible | How the call is traced | What you get |
|---|---|---|
| SIP signalling | INVITE, 200 OK, BYE and CANCEL, matched to media through the SDP | Both identities, devices, ring time, exact start and end |
| Encrypted signalling, normal media (WhatsApp, Signal, Teams, Meet, any WebRTC) | RTP headers stay readable in SRTP. A stream counts only after 8 in-order packets | Addresses, public address behind NAT, start, end, quality |
| Everything encrypted (VPN tunnel) | Timing alone: two steady streams of small packets at a voice codec's pace | Addresses, start, end. Marked "Packet timing and size only" |

## Risk scores

Each score is built from named reasons, which the dashboard shows. Reasons combine as `1 - (1-a)(1-b)...`. 30 and up raises an alert, 60 is high, 85 is critical.

| Reason | Points | Triggered by |
|---|---|---|
| Watchlisted IP / SIP identity | 75 | `data/watchlist.json` |
| SIP scanning | 65 | 20 probing or rejected requests in 10 min |
| Known attack tool | 60 | User agent such as SIPVicious |
| One-ring pattern | 55 | 5 calls dropped within 6 s |
| Many short calls | 45 | 5 answered calls under 10 s |
| Anonymising network | 40 | Watchlist category `tor`, `vpn`, `proxy` or `hidden-service` |
| Many destinations | 40 | 10 different numbers |
| Unusually many calls | 35 | 15 calls |
| Hidden signalling | 25 | Voice to an outside address with no setup visible |
| High-risk region | 15 | Countries in `high_risk_countries`. Can never raise an alert alone |

These weights and limits are starting values chosen by judgement, not learned from case data. Tune them in `config.json` before relying on them. **A score is a lead to check, not evidence.**

### Watchlists

Only public scanner names are included. Add your own IPs, or import a list (e.g. Tor's published exit list):

```bash
python tools/import_watchlist.py tor-exits.txt --category tor --label "Tor exit" --source "torproject.org 2026-12"
```

Changes apply within a second, with no restart.

## Settings

`config.json` overrides the defaults in `phonotrace/config.py`. The ones to check first:

- `site`: where the sensor is. Private addresses are placed here on the map.
- `trusted_infrastructure`: your own PBX or SIP proxies. **Set this**, or a busy PBX looks like one very busy caller.
- `detection.high_risk_countries`: defaults to `KP`, `IR`, `MM` (from FATF's "call for action" list). Replace with your own policy.
- `alerts.webhook_url`, `alerts.email`: off until set. The mail password comes from `PHONOTRACE_SMTP_PASSWORD`.

## Privacy and accountability

- Media, message bodies, keypad digits, passwords and encryption keys are dropped inside the packet parsers, so no later code can store them.
- People who aren't flagged appear as codes like `ID-3f9a2c81d0`, in the dashboard and in exports. Revealing one needs a written reason.
- Sign-ins, reveals, exports, deletions and sessions go in an audit log that shows if entries were changed or removed. Someone with both the database and `.phonotrace.key` could forge it, or cut entries off the end, so copy it elsewhere regularly.
- Unflagged records are deleted after 7 days and flagged ones after 90.
- The dashboard listens on this computer only and loads nothing from the internet. For remote use, go through an SSH tunnel.

`phonotrace.db` holds real identities, so **keep it on an encrypted disk**. Whether a capture is lawful depends on your jurisdiction: these controls support compliance and don't replace legal advice.

## Accuracy

```bash
python -m pytest                      # unit and integration tests
python tools/evaluate.py              # simulated traffic with known answers
python tools/evaluate.py --captures DIR --labels tests/ndpi_labels.json
```

| Test | Result |
|---|---|
| Simulated, 3 runs, 253,943 packets | 81 of 81 calls, 24 of 24 alerts, no false ones |
| Real captures without a call, 641 files | No false calls |
| Real captures with a call, 38 files | 22 found, 16 missed |

The simulator and the detector were written together, so treat the first row as a regression check, not proof of field accuracy. The real files are the public test captures from [nDPI](https://github.com/ntop/nDPI) (`tests/cfgs/default/pcap`). They were labelled by file name, not by inspecting each one, and 14 ambiguous files were left out. Several misses are clips with too few media packets to confirm a call.

To test with your own traffic, strip identities first: `python tools/anonymize_pcap.py real.pcap safe.pcap`

## Known limits

- **Not detected:** Zoom's and TeamSpeak's own formats, H.323, IAX2, and media sent over TCP.
- Timing-only detection can miss voice mixed with other tunnel traffic, and could mistake another steady 20 ms stream for voice.
- SIP messages split across TCP segments or IP fragments may be read only in part.
- With a relay (TURN) or proxy, the address seen is the relay's, not the other person's.
- Location is approximate (GeoLite2), and shows the VPN's or relay's location when one is used.
- Python handles a single link or office network, not an ISP backbone.

## Layout

```
app.py, main.py      web dashboard, terminal view
core.py              start-up, sessions, authorisation
phonotrace/          protocols, flows, engine, risk, intel, privacy, storage, alerts, capture, simulator
tools/               evaluate, import_watchlist, anonymize_pcap
data/                watchlist, demo data
tests/
```

Bundled: Socket.IO client (MIT), Atkinson Hyperlegible Next (OFL), Natural Earth land outline (public domain), GeoLite2 by MaxMind.
