#!/usr/bin/env python3
"""Gerçek dünya (GD) bulgularının elle işaretlenmesini birleştirir ve özetler (A-3 / K-32).

Girdi:
  --findings  findings.csv  (id,name,file,line,rule,algorithm,message,...)
  --labels    labels.txt    her satır "Gnnn|TP|gerekçe" (TP, FP ya da BELIRSIZ)
Çıktı (--out klasörü):
  labeled.csv     bulgu + karar + gerekçe + bağlam (uretim / test-ornek)
  summary.csv     kural x bağlam kesinlik tablosu
  kontrol_ornegi.csv  sabit tohumla seçilmiş %10'luk ikinci-göz örneklemi (kararlarımla)
  kontrol_ornegi_kor.csv  aynı örneklem, kararsız: Yunus kör işaretler
"""
from __future__ import annotations

import argparse
import csv
import math
import random
import re
import sys
from collections import Counter
from pathlib import Path

VERDICTS = ("TP", "FP", "BELIRSIZ")
RULES = ("CRY001", "CRY002", "CRY003", "CRY004", "CRY005")
# Klasör adı test/örnek kodunu işaret ediyorsa bulgu "test-ornek" bağlamına girer.
# Yalnızca klasör bileşenlerine bakılır, dosya adına bakılmaz.
_TEST_SEGMENT = re.compile(
    r"(^|[._-])(tests?|unittests?|livetests?|integrationtests?|samples?|sandbox|examples?)($|[._-])",
    re.IGNORECASE,
)


def context_of(path: str) -> str:
    """Bulgunun yolundan bağlamı çıkarır: 'test-ornek' ya da 'uretim'."""
    parts = path.replace("\\", "/").split("/")[:-1]
    return "test-ornek" if any(_TEST_SEGMENT.search(p) for p in parts) else "uretim"


def parse_labels(text: str) -> dict[str, tuple[str, str]]:
    labels: dict[str, tuple[str, str]] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        fields = line.split("|", 2)
        if len(fields) != 3:
            raise ValueError(f"{number}. satır 'id|karar|gerekçe' biçiminde değil")
        fid, verdict, reason = (f.strip() for f in fields)
        if verdict not in VERDICTS:
            raise ValueError(f"{fid}: bilinmeyen karar {verdict!r}")
        if not reason:
            raise ValueError(f"{fid}: gerekçe boş")
        if fid in labels:
            raise ValueError(f"{fid}: iki kez işaretlenmiş")
        labels[fid] = (verdict, reason)
    return labels


def merge(findings: list[dict[str, str]], labels: dict[str, tuple[str, str]]) -> list[dict[str, str]]:
    ids = {f["id"] for f in findings}
    missing = sorted(ids - labels.keys())
    extra = sorted(labels.keys() - ids)
    if missing or extra:
        raise ValueError(f"işaretlenmemiş: {missing[:5]}..., bulguda olmayan: {extra[:5]}...")
    rows = []
    for f in findings:
        verdict, reason = labels[f["id"]]
        rows.append({**f, "verdict": verdict, "note": reason, "context": context_of(f["file"])})
    return rows


def precision(tp: int, fp: int) -> float | None:
    return tp / (tp + fp) if tp + fp else None


def summarize(rows: list[dict[str, str]]) -> list[dict[str, object]]:
    """Kural x bağlam tablosu. Kesinlik BELIRSIZ hariç (TP/(TP+FP)); en kötü durum BELIRSIZ'i FP sayar."""
    out = []
    for rule in RULES + ("TOPLAM",):
        for ctx in ("uretim", "test-ornek", "hepsi"):
            sel = [r for r in rows
                   if (rule == "TOPLAM" or r["rule"] == rule) and (ctx == "hepsi" or r["context"] == ctx)]
            c = Counter(r["verdict"] for r in sel)
            p = precision(c["TP"], c["FP"])
            worst = precision(c["TP"], c["FP"] + c["BELIRSIZ"])
            out.append({
                "rule": rule, "context": ctx, "n": len(sel),
                "TP": c["TP"], "FP": c["FP"], "BELIRSIZ": c["BELIRSIZ"],
                "precision": "" if p is None else f"{p:.3f}",
                "precision_worst": "" if worst is None else f"{worst:.3f}",
            })
    return out


def control_sample(rows: list[dict[str, str]], fraction: float, seed: int) -> list[dict[str, str]]:
    """İkinci göz için sabit tohumla rastgele örneklem; karar ve gerekçe gizlenmez ama ayrı sütunda boş 'kontrol' alanı açılır."""
    k = max(1, math.ceil(len(rows) * fraction))
    picked = random.Random(seed).sample(rows, k)
    picked.sort(key=lambda r: r["id"])
    return [{**r, "kontrol_karari": "", "kontrol_notu": ""} for r in picked]


BLIND_COLUMNS = ("id", "name", "file", "line", "rule", "algorithm", "message", "context")


def blind_copy(row: dict[str, str]) -> dict[str, str]:
    """Karar ve gerekçeyi çıkarır; ikinci göz için boş karar sütunları bırakır."""
    return {**{k: row[k] for k in BLIND_COLUMNS}, "kontrol_karari": "", "kontrol_notu": ""}


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--findings", type=Path, required=True)
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--sample-fraction", type=float, default=0.10)
    ap.add_argument("--seed", type=int, default=20261206)
    args = ap.parse_args(argv)

    findings = list(csv.DictReader(args.findings.open(encoding="utf-8")))
    rows = merge(findings, parse_labels(args.labels.read_text(encoding="utf-8")))
    args.out.mkdir(parents=True, exist_ok=True)
    write_csv(args.out / "labeled.csv", rows)
    summary = summarize(rows)
    write_csv(args.out / "summary.csv", summary)
    sample = control_sample(rows, args.sample_fraction, args.seed)
    write_csv(args.out / "kontrol_ornegi.csv", sample)
    # Kör kopya: ikinci kişi benim kararımı görmeden işaretlesin, uyum sonra ölçülsün.
    write_csv(args.out / "kontrol_ornegi_kor.csv", [blind_copy(r) for r in sample])
    for s in summary:
        if s["context"] == "hepsi" or s["rule"] == "TOPLAM":
            print(f"{s['rule']:7} {s['context']:10} n={s['n']:3} TP={s['TP']:3} FP={s['FP']:2} "
                  f"B={s['BELIRSIZ']} P={s['precision']} P_kotu={s['precision_worst']}")
    print(f"kontrol örneklemi: {len(sample)} bulgu (tohum {args.seed})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
