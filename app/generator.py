from __future__ import annotations

import argparse
import json
import random
import string
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, List

from common import base32_encode_no_padding, to_dns_labels


BENIGN_DOMAINS = [
    "example.com",
    "internal.corp",
    "updates.internal",
    "cdn.service.local",
    "mail.corp",
    "auth.service",
    "files.internal",
]

BENIGN_HOSTS = [
    "www",
    "api",
    "cdn",
    "login",
    "assets",
    "app",
    "mfa",
    "intranet",
    "jira",
    "confluence",
]


def load_messages(path: Path) -> List[str]:
    return [line.strip() for line in path.read_text().splitlines() if line.strip()]


def random_session_id(length: int = 8) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))


def random_client_ip() -> str:
    return f"10.0.{random.randint(0, 255)}.{random.randint(1, 254)}"


def pick_qtype(malicious: bool = False) -> str:
    if malicious:
        return random.choices(["TXT", "A"], weights=[0.75, 0.25])[0]
    return random.choices(["A", "AAAA", "MX", "TXT"], weights=[0.6, 0.2, 0.15, 0.05])[0]


def build_malicious_qname(message: str, domain: str) -> str:
    session = random_session_id()
    encoded = base32_encode_no_padding(message.encode("utf-8"))
    labels = to_dns_labels(encoded, label_limit=50)
    domain_labels = domain.strip(".").split(".")
    return ".".join(labels + [session] + domain_labels)


def benign_qname() -> str:
    domain = random.choice(BENIGN_DOMAINS)
    host = random.choice(BENIGN_HOSTS)
    return ".".join([host, domain])


def generate_records(messages: Iterable[str], *, domain: str, benign_count: int) -> List[dict]:
    now = datetime.now(timezone.utc)
    records: List[dict] = []
    txn_id = 0

    for message in messages:
        qname = build_malicious_qname(message, domain)
        qtype = pick_qtype(malicious=True)
        txn_id += 1
        timestamp = now + timedelta(seconds=random.randint(0, 60))
        client_ip = random_client_ip()
        server_ip = "192.168.50.53"
        records.append(
            {
                "id": txn_id,
                "direction": "request",
                "timestamp": timestamp.isoformat(),
                "qname": qname,
                "qtype": qtype,
                "client_ip": client_ip,
                "server_ip": server_ip,
            }
        )
        # Simulated TXT acknowledgement from the authoritative server encoded in base32
        ack = base32_encode_no_padding(f"ACK:{message[:24]}".encode("utf-8"))
        records.append(
            {
                "id": txn_id,
                "direction": "response",
                "timestamp": (timestamp + timedelta(milliseconds=35)).isoformat(),
                "qname": qname,
                "qtype": qtype,
                "client_ip": client_ip,
                "server_ip": server_ip,
                "rcode": "NOERROR",
                "answer": ack,
            }
        )

    for _ in range(benign_count):
        qname = benign_qname()
        qtype = pick_qtype(malicious=False)
        txn_id += 1
        timestamp = now + timedelta(seconds=random.randint(0, 60))
        client_ip = random_client_ip()
        server_ip = "192.168.50.53"
        records.append(
            {
                "id": txn_id,
                "direction": "request",
                "timestamp": timestamp.isoformat(),
                "qname": qname,
                "qtype": qtype,
                "client_ip": client_ip,
                "server_ip": server_ip,
            }
        )
        benign_answer = "10.10.0." + str(random.randint(1, 200)) if qtype in {"A", "AAAA"} else "OK"
        records.append(
            {
                "id": txn_id,
                "direction": "response",
                "timestamp": (timestamp + timedelta(milliseconds=35)).isoformat(),
                "qname": qname,
                "qtype": qtype,
                "client_ip": client_ip,
                "server_ip": server_ip,
                "rcode": "NOERROR",
                "answer": benign_answer,
            }
        )

    random.shuffle(records)
    return records


def write_log(records: Iterable[dict], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w") as fh:
        for record in records:
            fh.write(json.dumps(record) + "\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Synthetic DNS tunneling log generator (offline).")
    parser.add_argument(
        "--messages",
        type=Path,
        default=Path("app") / "sample_messages.txt",
        help="Path to plaintext messages to encode.",
    )
    parser.add_argument(
        "--domain",
        default="exfil.lab",
        help="Authoritative domain appended to generated qnames.",
    )
    parser.add_argument(
        "--benign-count",
        type=int,
        default=40,
        help="Number of benign DNS queries to mix into the log.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("logs") / "dns.log",
        help="Path to write newline-delimited JSON log.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    messages = load_messages(args.messages)
    if not messages:
        raise SystemExit("No messages found to encode.")

    records = generate_records(messages, domain=args.domain, benign_count=args.benign_count)
    write_log(records, args.out)
    print(f"Wrote {len(records)} log lines to {args.out}")


if __name__ == "__main__":
    main()
