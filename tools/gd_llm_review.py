#!/usr/bin/env python3
"""GD üzerinde M4 hibrit katmanının etkisini işaretli bulgularla karşılaştırır (K-33).

Girdi:
  --labeled   docs/gd/labeled.csv  (elle işaretlenmiş kural bulguları, K-32)
  --logs      Evaluate --llm-log çıktılarının klasörü (<depo>_log.jsonl)
  --cry004-labels  (isteğe bağlı) docs/gd/llm_cry004_labels.txt: LLM eklemelerinin
              elle kararları, "depo|dosya|satır|TP/FP/BELIRSIZ|gerekçe"
Çıktı (--out klasörü):
  cry003_dogrulama.csv   her CRY003 doğrulaması: model kararı + elle verilen karar
  cry003_ozet.csv        düşürülen/korunan bulgular TP/FP/BELIRSIZ kırılımı, kesinlik önce/sonra
  cry004_yeni.csv        LLM'in eklediği CRY004 bulguları: elle işaretlenmek üzere (verdict boş)

Kesinlik yalnızca CRY003 için önce/sonra hesaplanır; CRY004 eklemeleri işaretlenene
kadar ölçülmüş sayılmaz.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gd_review import VERDICTS, context_of  # noqa: E402


def load_labeled(path: Path) -> dict[tuple[str, str, int, str], dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return {
            (row["name"], row["file"], int(row["line"]), row["rule"]): row
            for row in csv.DictReader(handle)
        }


def load_decisions(logs: Path) -> list[dict]:
    decisions = []
    for log in sorted(logs.glob("*_log.jsonl")):
        name = log.name[: -len("_log.jsonl")]
        for line in log.read_text(encoding="utf-8").splitlines():
            if line.strip():
                record = json.loads(line)
                record["name"] = name
                decisions.append(record)
    return decisions


def load_cry004_labels(path: Path) -> dict[tuple[str, str, int], tuple[str, str]]:
    labels = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        name, file, row, verdict, reason = line.split("|", 4)
        if verdict not in VERDICTS:
            raise ValueError(f"{path}:{number}: geçersiz karar {verdict!r}")
        labels[(name, file, int(row))] = (verdict, reason)
    return labels


def apply_cry004_labels(additions: list[dict], labels: dict) -> dict[str, object]:
    """Eklemelere elle kararı yazar; işaretlenmemiş ekleme varsa hata verir."""
    missing = [a for a in additions if (a["name"], a["file"], int(a["line"])) not in labels]
    if missing:
        raise ValueError(f"{len(missing)} CRY004 eklemesi işaretlenmemiş, ilki: {missing[0]['name']} {missing[0]['file']}:{missing[0]['line']}")
    for addition in additions:
        addition["verdict"], addition["note"] = labels[(addition["name"], addition["file"], int(addition["line"]))]
    counts = Counter(a["verdict"] for a in additions)
    return {
        "kume": "cry004_eklenen",
        **{verdict: counts.get(verdict, 0) for verdict in VERDICTS},
        "kesinlik": precision(counts.get("TP", 0), counts.get("FP", 0)),
    }


def precision(tp: int, fp: int) -> str:
    return f"{tp / (tp + fp):.3f}" if tp + fp else ""


def review(labeled: dict, decisions: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    """CRY003 doğrulamalarını elle kararlarla eşleştirir; özet ve CRY004 eklemelerini üretir."""
    verification = []
    for record in decisions:
        if record["question"] != "SecretVerification":
            continue
        key = (record["name"], record["file"], int(record["line"]), "CRY003")
        if key not in labeled:
            raise ValueError(f"CRY003 doğrulaması işaretli bulgularda yok: {key}")
        verification.append({
            "id": labeled[key]["id"],
            "name": record["name"],
            "file": record["file"],
            "line": record["line"],
            "llm_label": record["label"],
            "action": record["action"],
            "verdict": labeled[key]["verdict"],
            "context": labeled[key]["context"],
            "llm_reason": record["reason"],
        })

    all_cry003 = [row for row in labeled.values() if row["rule"] == "CRY003"]
    removed_ids = {row["id"] for row in verification if row["action"] == "removed"}
    before = Counter(row["verdict"] for row in all_cry003)
    after = Counter(row["verdict"] for row in all_cry003 if row["id"] not in removed_ids)
    removed = Counter(row["verdict"] for row in verification if row["action"] == "removed")
    checked = Counter(row["verdict"] for row in verification)

    summary = []
    for title, counts in (
        ("tum_cry003_once", before),
        ("dogrulanan", checked),
        ("dusurulen", removed),
        ("tum_cry003_sonra", after),
    ):
        summary.append({
            "kume": title,
            **{verdict: counts.get(verdict, 0) for verdict in VERDICTS},
            "kesinlik": precision(counts.get("TP", 0), counts.get("FP", 0)),
        })

    additions = [
        {
            "id": f"L{index:03d}",
            "name": record["name"],
            "file": record["file"],
            "line": record["line"],
            "subject": record["subject"],
            "llm_reason": record["reason"],
            "context": context_of(record["file"]),
            "verdict": "",
            "note": "",
        }
        for index, record in enumerate(
            (r for r in decisions if r["question"] == "WeakRandomPurpose" and r["action"] == "added"),
            start=1,
        )
    ]
    return verification, summary, additions


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--labeled", type=Path, required=True)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cry004-labels", type=Path)
    args = parser.parse_args(argv)

    verification, summary, additions = review(load_labeled(args.labeled), load_decisions(args.logs))
    if args.cry004_labels is not None:
        summary.append(apply_cry004_labels(additions, load_cry004_labels(args.cry004_labels)))
    args.out.mkdir(parents=True, exist_ok=True)
    write_csv(args.out / "cry003_dogrulama.csv", verification,
              ["id", "name", "file", "line", "llm_label", "action", "verdict", "context", "llm_reason"])
    write_csv(args.out / "cry003_ozet.csv", summary, ["kume", *VERDICTS, "kesinlik"])
    write_csv(args.out / "cry004_yeni.csv", additions,
              ["id", "name", "file", "line", "subject", "llm_reason", "context", "verdict", "note"])

    for row in summary:
        print(f"{row['kume']:<18} TP {row['TP']:>3}  FP {row['FP']:>3}  BELIRSIZ {row['BELIRSIZ']:>2}  kesinlik {row['kesinlik']}")
    print(f"CRY004 eklemesi: {len(additions)} (elle işaretlenecek: {args.out / 'cry004_yeni.csv'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
