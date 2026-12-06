#!/usr/bin/env python3
"""Hold-out corpus v5 structural and manifest validator (Python 3 stdlib only)."""

from __future__ import annotations

import csv
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

EXPECTED_FOLDERS: dict[str, dict[str, object]] = {
    "CRY001": {"files": 10, "clean": 4, "vuln": 6, "rules": {"CRY001": 8}},
    "CRY002": {"files": 10, "clean": 4, "vuln": 6, "rules": {"CRY002": 6}},
    "CRY003": {"files": 10, "clean": 4, "vuln": 6, "rules": {"CRY003": 6}},
    "CRY004": {"files": 10, "clean": 4, "vuln": 6, "rules": {"CRY004": 6}},
    "CRY005": {"files": 10, "clean": 4, "vuln": 6, "rules": {"CRY005": 8}},
    "Realistic": {
        "files": 10,
        "clean": 3,
        "vuln": 7,
        "rules": {"CRY001": 4, "CRY002": 2, "CRY003": 3, "CRY004": 4, "CRY005": 3},
    },
}

VALID_RULES = {"CRY001", "CRY002", "CRY003", "CRY004", "CRY005"}

FORBIDDEN_COMMENT_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"\bexpect\b",
        r"\binsecure\b",
        r"\bvulnerable\b",
        r"\bvuln\b",
        r"\bunsafe[\s_-]*crypto\b",
        r"\bunsafe\b",
        r"\btrap\b",
        r"\bbad[\s_-]*key\b",
        r"\bbad\b",
        r"\bsafe\b",
        r"\bweak\b",
        r"\bhardcoded\b",
        r"\bbroken\b",
        r"\bflaw\b",
        r"\bcry00[1-5]\b",
        r"\btrue[\s_-]*positive\b",
        r"\bfalse[\s_-]*positive\b",
        r"\bpositive\b",
        r"\bnegative\b",
    ]
]

FORBIDDEN_FILENAME_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"expect",
        r"insecure",
        r"vulnerable",
        r"vuln",
        r"unsafe",
        r"trap",
        r"bad",
        r"safe",
        r"weak",
        r"hardcoded",
        r"broken",
        r"flaw",
        r"cry00[1-5]",
        r"positive",
        r"negative",
        r"legacy",
        r"secure",
    ]
]

FORBIDDEN_CODE_MARKERS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"\bEXPECT\b",
        r"unsafe-crypto",
        r"\bbad\s+key\b",
        r"\bCRY00[1-5]\b",
    ]
]


def extract_comments(source: str) -> list[tuple[int, str]]:
    """Extract C# single-line and block comments without being fooled by strings."""
    comments: list[tuple[int, str]] = []
    i = 0
    n = len(source)
    line_no = 1
    in_string = False
    in_verbatim = False
    in_char = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
            elif ch == "\n":
                line_no += 1
                in_string = False
            i += 1
            continue

        if in_verbatim:
            if ch == '"':
                if nxt == '"':
                    i += 2
                    continue
                in_verbatim = False
            elif ch == "\n":
                line_no += 1
            i += 1
            continue

        if in_char:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_char = False
            elif ch == "\n":
                line_no += 1
                in_char = False
            i += 1
            continue

        if ch == "@" and nxt == '"':
            in_verbatim = True
            i += 2
            continue
        if ch == "$" and nxt == "@" and i + 2 < n and source[i + 2] == '"':
            in_verbatim = True
            i += 3
            continue
        if ch == "@" and nxt == "$" and i + 2 < n and source[i + 2] == '"':
            in_verbatim = True
            i += 3
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "'":
            in_char = True
            i += 1
            continue

        if ch == "/" and nxt == "/":
            start_line = line_no
            end = source.find("\n", i)
            if end == -1:
                comments.append((start_line, source[i:]))
                break
            comments.append((start_line, source[i:end]))
            line_no += 1
            i = end + 1
            continue

        if ch == "/" and nxt == "*":
            start_line = line_no
            end = source.find("*/", i + 2)
            if end == -1:
                text = source[i:]
                comments.append((start_line, text))
                break
            text = source[i : end + 2]
            comments.append((start_line, text))
            line_no += text.count("\n")
            i = end + 2
            continue

        if ch == "\n":
            line_no += 1
        i += 1

    return comments


def is_blank_or_comment_only(line_text: str) -> bool:
    stripped = line_text.strip()
    if not stripped:
        return True
    if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
        return True
    if stripped == "*/":
        return True
    return False


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    # Depoya alınırken uyarlandı (K-35/K-40): .cs dosyaları ve labels.csv tests/CorpusV5/ altında,
    # bu betik tests/CorpusV5Build/ altında. Kök olarak tests/CorpusV5 verilir.
    corpus_dir = root
    manifest_path = root / "labels.csv"

    if not corpus_dir.is_dir():
        return [f"corpus klasörü bulunamadı: {corpus_dir}"]
    if not manifest_path.is_file():
        return [f"labels.csv bulunamadı: {manifest_path}"]

    # 1. Discover files on disk
    disk_cs_files: set[str] = set()
    for item in sorted(corpus_dir.rglob("*")):
        if item.is_dir():
            rel_parts = item.relative_to(corpus_dir).parts
            if len(rel_parts) == 1 and rel_parts[0] not in EXPECTED_FOLDERS:
                errors.append(f"Beklenmeyen alt klasör: {rel_parts[0]}")
            elif len(rel_parts) > 1:
                errors.append(f"Beklenmeyen iç içe klasör: {'/'.join(rel_parts)}")
            continue
        rel = item.relative_to(corpus_dir).as_posix()
        if rel == "labels.csv":
            continue
        if item.suffix != ".cs":
            errors.append(f"corpus altında .cs dışı dosya: {rel}")
            continue
        parts = rel.split("/")
        if len(parts) != 2 or parts[0] not in EXPECTED_FOLDERS:
            errors.append(f"Beklenmeyen dosya konumu: {rel}")
            continue
        disk_cs_files.add(rel)

    # 2. Parse manifest
    rows: list[tuple[int, str, str, str]] = []
    with manifest_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            return ["labels.csv boş"]
        if header != ["file", "rule", "line"]:
            errors.append(f"labels.csv başlığı hatalı: {header}")
        for idx, row in enumerate(reader, start=2):
            if len(row) != 3:
                errors.append(f"labels.csv satır {idx}: 3 sütun bekleniyor, {len(row)} bulundu")
                continue
            file_rel, rule, line_str = row[0].strip(), row[1].strip(), row[2].strip()
            if "\\" in file_rel:
                errors.append(f"labels.csv satır {idx}: ters eğik çizgi yasak ({file_rel})")
            rows.append((idx, file_rel, rule, line_str))

    manifest_files = {r[1] for r in rows}

    # 3. Check 1-to-1 file coverage
    missing_in_manifest = sorted(disk_cs_files - manifest_files)
    missing_on_disk = sorted(manifest_files - disk_cs_files)
    for rel in missing_in_manifest:
        errors.append(f"Manifestte eksik dosya: {rel}")
    for rel in missing_on_disk:
        errors.append(f"Diskte eksik dosya: {rel}")

    # Cache file lines
    file_lines_cache: dict[str, list[str]] = {}
    file_text_cache: dict[str, str] = {}
    for rel in sorted(disk_cs_files):
        text = (corpus_dir / rel).read_text(encoding="utf-8")
        file_text_cache[rel] = text
        file_lines_cache[rel] = text.splitlines()

    # 4. Validate rows & per-file rules
    per_file_rows: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
    seen_triples: set[tuple[str, str, str]] = set()
    for csv_line, file_rel, rule, line_str in rows:
        triple = (file_rel, rule, line_str)
        if triple in seen_triples:
            errors.append(f"labels.csv satır {csv_line}: yinelenen kayıt ({file_rel}, {rule}, {line_str})")
        seen_triples.add(triple)
        per_file_rows[file_rel].append((csv_line, rule, line_str))

    folder_clean_counts: Counter[str] = Counter()
    folder_vuln_counts: Counter[str] = Counter()
    folder_rule_counts: dict[str, Counter[str]] = defaultdict(Counter)

    for file_rel, entries in sorted(per_file_rows.items()):
        folder = file_rel.split("/")[0] if "/" in file_rel else ""
        has_none = any(r == "NONE" for _, r, _ in entries)
        if has_none:
            if len(entries) != 1:
                errors.append(f"{file_rel}: NONE etiketi başka etiketlerle birlikte olamaz")
            csv_line, _, line_str = entries[0]
            if line_str != "":
                errors.append(f"labels.csv satır {csv_line}: NONE satırında satır numarası boş olmalı")
            if file_rel in disk_cs_files:
                folder_clean_counts[folder] += 1
        else:
            if file_rel in disk_cs_files:
                folder_vuln_counts[folder] += 1
            for csv_line, rule, line_str in entries:
                if rule not in VALID_RULES:
                    errors.append(f"labels.csv satır {csv_line}: geçersiz kural '{rule}'")
                    continue
                if not line_str.isdigit():
                    errors.append(f"labels.csv satır {csv_line}: geçersiz satır numarası '{line_str}'")
                    continue
                line_num = int(line_str)
                if file_rel in file_lines_cache:
                    lines = file_lines_cache[file_rel]
                    if line_num < 1 or line_num > len(lines):
                        errors.append(
                            f"labels.csv satır {csv_line}: satır {line_num} dosya sınırları dışında (1..{len(lines)})"
                        )
                    elif is_blank_or_comment_only(lines[line_num - 1]):
                        errors.append(
                            f"labels.csv satır {csv_line}: {file_rel}:{line_num} boş veya yalnızca yorum satırı"
                        )
                    folder_rule_counts[folder][rule] += 1

    # 5. Check exact folder & rule counts
    total_files = 0
    total_labels = 0
    for folder, spec in EXPECTED_FOLDERS.items():
        actual_files = sum(1 for rel in disk_cs_files if rel.startswith(folder + "/"))
        actual_clean = folder_clean_counts[folder]
        actual_vuln = folder_vuln_counts[folder]
        actual_rules = dict(folder_rule_counts[folder])
        total_files += actual_files
        total_labels += sum(actual_rules.values())

        if actual_files != spec["files"]:
            errors.append(f"{folder}: dosya sayısı {actual_files}, beklenen {spec['files']}")
        if actual_clean != spec["clean"]:
            errors.append(f"{folder}: temiz dosya sayısı {actual_clean}, beklenen {spec['clean']}")
        if actual_vuln != spec["vuln"]:
            errors.append(f"{folder}: hatalı dosya sayısı {actual_vuln}, beklenen {spec['vuln']}")
        if actual_rules != spec["rules"]:
            errors.append(f"{folder}: etiket dağılımı {actual_rules}, beklenen {spec['rules']}")

    if total_files != 60:
        errors.append(f"Toplam dosya sayısı {total_files}, beklenen 60")
    if total_labels != 50:
        errors.append(f"Toplam etiket sayısı {total_labels}, beklenen 50")

    # 6. Check Realistic line lengths (80..150)
    for rel in sorted(disk_cs_files):
        if rel.startswith("Realistic/"):
            line_count = len(file_lines_cache[rel])
            if not (80 <= line_count <= 150):
                errors.append(f"{rel}: satır sayısı {line_count}, beklenen aralık 80..150")

    # 7. Check forbidden words in filenames, comments, and explicit code markers
    for rel in sorted(disk_cs_files):
        stem = Path(rel).stem
        for pat in FORBIDDEN_FILENAME_PATTERNS:
            if pat.search(stem):
                errors.append(f"{rel}: dosya adında yasak kelime eşleşmesi ({pat.pattern})")

        text = file_text_cache[rel]
        for pat in FORBIDDEN_CODE_MARKERS:
            if pat.search(text):
                errors.append(f"{rel}: kaynak kodda yasak işaret ({pat.pattern})")

        for line_no, comment_text in extract_comments(text):
            for pat in FORBIDDEN_COMMENT_PATTERNS:
                if pat.search(comment_text):
                    errors.append(f"{rel}:{line_no}: yorumda yasak kelime ({pat.pattern})")

    return errors


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "CorpusV5"
    errors = validate(root)
    if errors:
        for err in errors:
            print(f"HATA: {err}")
        print(f"Toplam {len(errors)} hata bulundu.")
        print("BAŞARISIZ")
        return 1

    print("Dosya sayısı: 60 (Temiz: 23, Hatalı: 37), Etiket sayısı: 50")
    print("GEÇTİ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
