#!/usr/bin/env python3
"""Structural and integrity validator for Hold-Out Corpus v4."""

from __future__ import annotations

import argparse
import csv
import pathlib
import re
import sys
from collections import Counter, defaultdict

EXPECTED_FOLDERS: dict[str, dict[str, object]] = {
    "CRY001": {"files": 10, "clean": 4, "faulty": 6, "rules": {"CRY001": 8}},
    "CRY002": {"files": 10, "clean": 4, "faulty": 6, "rules": {"CRY002": 6}},
    "CRY003": {"files": 10, "clean": 4, "faulty": 6, "rules": {"CRY003": 6}},
    "CRY004": {"files": 10, "clean": 4, "faulty": 6, "rules": {"CRY004": 6}},
    "CRY005": {"files": 10, "clean": 4, "faulty": 6, "rules": {"CRY005": 8}},
    "Realistic": {
        "files": 10,
        "clean": 3,
        "faulty": 7,
        "rules": {"CRY001": 4, "CRY002": 2, "CRY003": 3, "CRY004": 4, "CRY005": 3},
    },
}

VALID_RULES = {"CRY001", "CRY002", "CRY003", "CRY004", "CRY005"}

FORBIDDEN_IN_COMMENTS_AND_FILENAMES = re.compile(
    r"(?:expect|insecure|vulnerable|unsafe-crypto|unsafe|trap|bad[\s_-]*key|\bbad\b|"
    r"\bweak\b|\bbroken\b|hardcoded|predictable|\bsafe\b|tuzak|guvensiz|hatali|"
    r"false[\s_-]*positive|true[\s_-]*positive|cry00[1-5])",
    re.IGNORECASE,
)

FORBIDDEN_ANYWHERE_IN_CODE = re.compile(
    r"(?:\bEXPECT\b|insecure|vulnerable|unsafe-crypto|bad[\s_-]*key|\btrap\b|CRY00[1-5])",
    re.IGNORECASE,
)

TYPE_DECL_RE = re.compile(
    r"\b(?:class|record|struct|interface)\s+[A-Za-z_][A-Za-z0-9_]*\b"
)


def extract_csharp_comments(source: str) -> list[tuple[int, str]]:
    """Extract (line_number, comment_text) from C# source while respecting string literals."""
    comments: list[tuple[int, str]] = []
    i = 0
    n = len(source)
    line = 1
    in_string = False
    in_verbatim = False
    in_char = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_string:
            if in_verbatim:
                if ch == '"' and nxt == '"':
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
                    in_verbatim = False
            else:
                if ch == "\\" and i + 1 < n:
                    if nxt == "\n":
                        line += 1
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
            if ch == "\n":
                line += 1
            i += 1
            continue

        if in_char:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_char = False
            if ch == "\n":
                line += 1
            i += 1
            continue

        if ch == "@" and nxt == '"':
            in_string = True
            in_verbatim = True
            i += 2
            continue
        if ch == "$" and nxt == "@" and i + 2 < n and source[i + 2] == '"':
            in_string = True
            in_verbatim = True
            i += 3
            continue
        if ch == "@" and nxt == "$" and i + 2 < n and source[i + 2] == '"':
            in_string = True
            in_verbatim = True
            i += 3
            continue
        if ch == '"':
            in_string = True
            in_verbatim = False
            i += 1
            continue
        if ch == "'":
            in_char = True
            i += 1
            continue

        if ch == "/" and nxt == "/":
            start = i
            start_line = line
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            comments.append((start_line, source[start:i]))
            continue

        if ch == "/" and nxt == "*":
            start = i
            start_line = line
            i += 2
            while i < n:
                if source[i] == "\n":
                    line += 1
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    break
                i += 1
            comments.append((start_line, source[start:i]))
            continue

        if ch == "\n":
            line += 1
        i += 1

    return comments


def is_blank_or_comment_only(line_text: str) -> bool:
    stripped = line_text.strip()
    if not stripped:
        return True
    if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
        return True
    return False


def validate(root: pathlib.Path) -> list[str]:
    # Depoya alınırken uyarlandı (K-35): .cs dosyaları ve labels.csv tests/CorpusV4/ altında,
    # bu betik tests/CorpusV4Build/ altında. Kök olarak tests/CorpusV4 verilir.
    errors: list[str] = []
    corpus_dir = root
    labels_path = root / "labels.csv"

    if not corpus_dir.is_dir():
        return [f"Missing corpus directory: {corpus_dir}"]
    if not labels_path.is_file():
        return [f"Missing manifest file: {labels_path}"]

    # 1. Discover files on disk under corpus/
    disk_cs_files: set[str] = set()
    for path in sorted(corpus_dir.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(corpus_dir).as_posix()
        if rel == "labels.csv":
            continue
        if path.suffix != ".cs":
            errors.append(f"Non-.cs file found in corpus: {rel}")
            continue
        parts = rel.split("/")
        if len(parts) != 2 or parts[0] not in EXPECTED_FOLDERS:
            errors.append(f"Unexpected file location in corpus: {rel}")
            continue
        disk_cs_files.add(rel)

    # 2. Parse labels.csv
    manifest_rows: list[tuple[int, str, str, str]] = []
    with labels_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            return ["labels.csv is empty"]
        if header != ["file", "rule", "line"]:
            errors.append(f"Invalid CSV header: {header!r} (expected ['file', 'rule', 'line'])")
        for row_num, row in enumerate(reader, start=2):
            if not row:
                continue
            if len(row) != 3:
                errors.append(f"labels.csv line {row_num}: expected 3 columns, got {len(row)}")
                continue
            file_rel, rule, line_str = row[0].strip(), row[1].strip(), row[2].strip()
            if "\\" in file_rel:
                errors.append(f"labels.csv line {row_num}: backslash not allowed in path ({file_rel})")
            manifest_rows.append((row_num, file_rel, rule, line_str))

    manifest_files: set[str] = {r[1] for r in manifest_rows}

    missing_in_manifest = sorted(disk_cs_files - manifest_files)
    missing_on_disk = sorted(manifest_files - disk_cs_files)
    for m in missing_in_manifest:
        errors.append(f"Disk file missing from labels.csv: {m}")
    for m in missing_on_disk:
        errors.append(f"Manifest file missing on disk: {m}")

    # 3. Validate row semantics, line bounds, duplicates, NONE exclusivity
    rows_by_file: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
    seen_triples: set[tuple[str, str, str]] = set()
    file_lines_cache: dict[str, list[str]] = {}

    for rel in sorted(disk_cs_files):
        text = (corpus_dir / rel).read_text(encoding="utf-8")
        file_lines_cache[rel] = text.splitlines()

    for row_num, file_rel, rule, line_str in manifest_rows:
        triple = (file_rel, rule, line_str)
        if triple in seen_triples:
            errors.append(f"labels.csv line {row_num}: duplicate entry {triple}")
        seen_triples.add(triple)
        rows_by_file[file_rel].append((row_num, rule, line_str))

        if rule == "NONE":
            if line_str != "":
                errors.append(f"labels.csv line {row_num}: NONE row must have empty line column ({file_rel})")
            continue

        if rule not in VALID_RULES:
            errors.append(f"labels.csv line {row_num}: unknown rule '{rule}' ({file_rel})")
            continue

        if not line_str.isdigit():
            errors.append(f"labels.csv line {row_num}: invalid line number '{line_str}' ({file_rel})")
            continue

        line_no = int(line_str)
        if file_rel in file_lines_cache:
            lines = file_lines_cache[file_rel]
            if line_no < 1 or line_no > len(lines):
                errors.append(
                    f"labels.csv line {row_num}: line {line_no} out of range 1..{len(lines)} ({file_rel})"
                )
            elif is_blank_or_comment_only(lines[line_no - 1]):
                errors.append(
                    f"labels.csv line {row_num}: line {line_no} is blank or comment-only ({file_rel})"
                )

    for file_rel, entries in sorted(rows_by_file.items()):
        rules = [r for _, r, _ in entries]
        if "NONE" in rules and len(rules) > 1:
            errors.append(f"File labeled NONE has additional labels: {file_rel}")

    # 4. Validate exact per-folder counts
    folder_files: dict[str, set[str]] = defaultdict(set)
    folder_clean: dict[str, int] = Counter()
    folder_faulty: dict[str, int] = Counter()
    folder_rule_counts: dict[str, Counter[str]] = defaultdict(Counter)

    for rel in sorted(disk_cs_files):
        folder = rel.split("/")[0]
        folder_files[folder].add(rel)
        entries = rows_by_file.get(rel, [])
        rules = [r for _, r, _ in entries]
        if rules == ["NONE"]:
            folder_clean[folder] += 1
        elif rules:
            folder_faulty[folder] += 1
            for r in rules:
                if r != "NONE":
                    folder_rule_counts[folder][r] += 1

    for folder, spec in EXPECTED_FOLDERS.items():
        actual_files = len(folder_files[folder])
        actual_clean = folder_clean[folder]
        actual_faulty = folder_faulty[folder]
        actual_rules = dict(sorted(folder_rule_counts[folder].items()))
        expected_rules = dict(sorted(spec["rules"].items()))  # type: ignore[union-attr]

        if actual_files != spec["files"]:
            errors.append(f"{folder}: expected {spec['files']} files, found {actual_files}")
        if actual_clean != spec["clean"]:
            errors.append(f"{folder}: expected {spec['clean']} clean files, found {actual_clean}")
        if actual_faulty != spec["faulty"]:
            errors.append(f"{folder}: expected {spec['faulty']} faulty files, found {actual_faulty}")
        if actual_rules != expected_rules:
            errors.append(f"{folder}: expected rule counts {expected_rules}, found {actual_rules}")

    # 5. Forbidden words in filenames, comments, and code + Realistic length/multi-type checks
    for rel in sorted(disk_cs_files):
        folder, filename = rel.split("/")
        stem = pathlib.Path(filename).stem
        if FORBIDDEN_IN_COMMENTS_AND_FILENAMES.search(stem):
            match = FORBIDDEN_IN_COMMENTS_AND_FILENAMES.search(stem)
            errors.append(f"Forbidden word '{match.group(0)}' in filename: {rel}")  # type: ignore[union-attr]

        source = (corpus_dir / rel).read_text(encoding="utf-8")
        lines = file_lines_cache[rel]

        for comment_line, comment_text in extract_csharp_comments(source):
            m = FORBIDDEN_IN_COMMENTS_AND_FILENAMES.search(comment_text)
            if m:
                errors.append(f"Forbidden word '{m.group(0)}' in comment at {rel}:{comment_line}")

        for idx, line_text in enumerate(lines, start=1):
            m = FORBIDDEN_ANYWHERE_IN_CODE.search(line_text)
            if m:
                errors.append(f"Forbidden marker '{m.group(0)}' in code at {rel}:{idx}")

        if folder == "Realistic":
            if not (80 <= len(lines) <= 150):
                errors.append(f"Realistic file out of 80..150 line range ({len(lines)} lines): {rel}")
            type_count = len(TYPE_DECL_RE.findall(source))
            if type_count < 2:
                errors.append(f"Realistic file has fewer than 2 type declarations ({type_count}): {rel}")

    return errors


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="Validate Hold-Out Corpus v4.")
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent / "CorpusV4",
        help="tests/CorpusV4 (the .cs folders and labels.csv)",
    )
    args = parser.parse_args()

    errors = validate(args.root)
    if errors:
        for err in errors:
            print(f"HATA: {err}")
        print(f"Toplam hata: {len(errors)}")
        print("BAŞARISIZ")
        return 1

    print("Tum yapisal, dagilim, satir ve yasak kelime kontrolleri basarili (60 dosya, 50 etiket).")
    print("GEÇTİ")
    return 0


if __name__ == "__main__":
    sys.exit(main())
