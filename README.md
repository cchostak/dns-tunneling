DNS Tunneling Detection Lab (Offline)
=====================================

This repo simulates DNS tunneling entirely offline. It generates synthetic DNS query logs that mimic exfiltration patterns (long base32-like labels, chunking, random session IDs) and analyzes those logs to flag suspicious queries and decode embedded payloads. There is no live DNS server or client—only log generation and analysis.

## Quickstart
- Generate a log with mixed benign and suspicious traffic:
  ```bash
  python3 app/generator.py --out logs/dns.log --benign-count 60 --domain exfil.lab
  ```
- Analyze the log and write a report:
  ```bash
  python3 app/analyzer.py --in logs/dns.log --out reports/report.json --min-score 4.0 --base-domain exfil.lab
  ```

## Log format
- Newline-delimited JSON. Each DNS transaction is logged twice: a `direction: "request"` entry and a paired `direction: "response"` entry (matching `id`).
- Common fields: `id`, `direction`, `timestamp`, `qname`, `qtype`, `client_ip`, `server_ip`. Responses add `rcode` and `answer`.
- Malicious-style requests encode base32 payload chunks as labels, include a random session ID, and end with the supplied domain (e.g., `<chunk>.<chunk>.<session>.exfil.lab`). Responses mimic TXT ACKs encoded in base32.
- Benign requests include short hostnames against common internal domains, with straightforward A/AAAA/TXT answers.

## Generator details (`app/generator.py`)
- Reads plaintext messages from `app/sample_messages.txt`.
- Encodes messages using RFC4648 base32 without padding, splits into DNS-safe labels (<=50 chars), appends a random session ID plus the chosen domain, and emits randomized `qtype` values (TXT favored for suspicious traffic).
- Mixes in configurable benign noise (`--benign-count`) and writes paired request/response records to `--out` (default `logs/dns.log`).

## Analyzer details (`app/analyzer.py`)
- Ingests the log file, computes heuristics (total qname length, label count, max label length, per-label Shannon entropy, base32 character ratio, and TXT usage), and scores each query.
- Ignores response entries when scoring. Outputs JSON with a summary, top suspicious qnames, and grouping by session label. When scores exceed the `--min-score` threshold and labels look base32-like, the analyzer attempts to decode the payload by reassembling the base32 chunks.

## Conceptual client/server flow (non-runnable)
- Client base32-encodes data and embeds it into labels: `<chunk>.<chunk>.<session>.exfil.lab`.
- Client sends DNS queries (often TXT/A) toward an authoritative server for `exfil.lab`.
- Server parses the qname, extracts/decodes the payload, and may reply with a TXT “ACK” (also base32-encoded) or an IP if using A/AAAA responses.
- Each exchange forms a request/response pair; multiple pairs with the same session ID reconstruct the full payload on the server side.

## Container usage
- Build once:
  ```bash
  docker compose build
  ```
- Run generator/analyzer inside the container:
  ```bash
  docker compose run --rm lab python app/generator.py
  docker compose run --rm lab python app/analyzer.py
  ```

## Notes
- Python 3.11+ required.
- This lab is log-based only; no DNS listeners, upstream resolution, or live tunneling are implemented.
