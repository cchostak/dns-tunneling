from __future__ import annotations

import argparse
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from common import base32_decode_no_padding, base32_ratio, is_base32ish_label, shannon_entropy


@dataclass
class ScoredQuery:
    record: dict
    score: float
    session: Optional[str]
    decoded_payload: Optional[str]


def load_log(path: Path) -> List[dict]:
    if not path.exists():
        raise SystemExit(f"Log file not found: {path}")
    lines = path.read_text().splitlines()
    records = []
    for idx, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"Invalid JSON on line {idx}: {exc}")
    return records


def strip_base_domain(qname: str, base_domain: str) -> List[str]:
    labels = qname.strip(".").split(".")
    suffix = base_domain.strip(".").split(".")
    if len(labels) >= len(suffix) and labels[-len(suffix) :] == suffix:
        return labels[: -len(suffix)]
    return labels


def extract_session_and_payload(qname: str, base_domain: str) -> Tuple[Optional[str], List[str]]:
    labels = strip_base_domain(qname, base_domain)
    if len(labels) < 2:
        return None, []
    session = labels[-1]
    payload_labels = labels[:-1]
    return session, payload_labels


def compute_score(qname: str, qtype: str) -> float:
    labels = qname.strip(".").split(".")
    total_len = len(qname)
    label_lengths = [len(label) for label in labels]
    max_label_len = max(label_lengths) if label_lengths else 0
    entropy_scores = [shannon_entropy(label) for label in labels]
    base32ish_labels = sum(1 for label in labels if is_base32ish_label(label))
    num_labels = len(labels)

    score = 0.0
    # Length and label count contributions
    if total_len > 60:
        score += (total_len - 60) / 15
    if max_label_len > 20:
        score += (max_label_len - 20) / 10
    if num_labels > 4:
        score += (num_labels - 4) * 0.5

    # Entropy and alphabet signals
    if entropy_scores:
        avg_entropy = sum(entropy_scores) / len(entropy_scores)
        if avg_entropy > 3.5:
            score += (avg_entropy - 3.5) * 1.2
    score += base32ish_labels * 0.8

    # QTYPE rarity
    if qtype.upper() == "TXT":
        score += 1.5

    return score


def decode_payload(payload_labels: List[str]) -> Optional[str]:
    if not payload_labels:
        return None
    if any(base32_ratio(label) < 0.7 for label in payload_labels):
        return None
    encoded = "".join(payload_labels)
    try:
        return base32_decode_no_padding(encoded).decode("utf-8")
    except Exception:
        return None


def analyze(records: List[dict], *, base_domain: str, min_score: float) -> Dict:
    scored: List[ScoredQuery] = []

    for record in records:
        if record.get("direction") == "response":
            continue
        qname = record.get("qname", "")
        qtype = record.get("qtype", "")
        session, payload_labels = extract_session_and_payload(qname, base_domain)
        score = compute_score(qname, qtype)
        decoded_payload = None
        if score >= min_score:
            decoded_payload = decode_payload(payload_labels)
        scored.append(
            ScoredQuery(
                record=record,
                score=score,
                session=session,
                decoded_payload=decoded_payload,
            )
        )

    scored_sorted = sorted(scored, key=lambda s: s.score, reverse=True)
    top_suspicious = [
        {
            "qname": s.record.get("qname"),
            "score": round(s.score, 2),
            "qtype": s.record.get("qtype"),
            "client_ip": s.record.get("client_ip"),
            "timestamp": s.record.get("timestamp"),
            "session": s.session,
            "decoded_payload": s.decoded_payload,
        }
        for s in scored_sorted
        if s.score >= min_score
    ]

    sessions: Dict[str, dict] = {}
    for item in top_suspicious:
        session = item.get("session") or "unknown"
        sessions.setdefault(session, {"session": session, "queries": [], "decoded_payloads": []})
        sessions[session]["queries"].append(
            {"qname": item["qname"], "score": item["score"], "timestamp": item["timestamp"], "qtype": item["qtype"]}
        )
        if item.get("decoded_payload"):
            sessions[session]["decoded_payloads"].append(item["decoded_payload"])

    return {
        "summary": {
            "total_records": len(records),
            "suspicious_records": len(top_suspicious),
            "min_score": min_score,
        },
        "top_suspicious": top_suspicious,
        "sessions": list(sessions.values()),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Analyze DNS logs for tunneling patterns.")
    parser.add_argument(
        "--in",
        dest="input",
        type=Path,
        default=Path("logs") / "dns.log",
        help="Path to newline-delimited DNS query log (JSON lines).",
    )
    parser.add_argument(
        "--out",
        dest="output",
        type=Path,
        default=Path("reports") / "report.json",
        help="Path to write JSON report.",
    )
    parser.add_argument(
        "--min-score",
        dest="min_score",
        type=float,
        default=4.0,
        help="Minimum suspiciousness score to include in report.",
    )
    parser.add_argument(
        "--base-domain",
        dest="base_domain",
        default="exfil.lab",
        help="Expected authoritative domain suffix for tunneling traffic.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    records = load_log(args.input)
    report = analyze(records, base_domain=args.base_domain, min_score=args.min_score)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2))
    print(f"Wrote report to {args.output}")


if __name__ == "__main__":
    main()
