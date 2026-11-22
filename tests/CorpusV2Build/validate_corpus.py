#!/usr/bin/env python3
"""Structural checks for the CorpusV2 hold-out corpus.

Usage:  python tests/CorpusV2Build/validate_corpus.py [--json]

Checks
  * every `// EXPECT: CRY00X` tag is directly followed (after any further stacked tags) by a code line
  * stacked tags above one line name different rules
  * clean files: line 1 is exactly `// EXPECT: NONE` and no other EXPECT tag appears
  * vulnerable files: at least one CRY tag and no NONE tag
  * tags are well-formed; no stray "EXPECT" text anywhere else
  * distribution: per rule folder 6 vulnerable (holding a tag of that rule) + 4 clean;
    Realistic/ has 10 files of 80-150 lines with several types, >= 3 clean, >= 1 multi-rule
  * tests/CorpusV2 holds only .cs files; namespaces are unique
Exit code 0 when everything passes, 1 otherwise.
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "CorpusV2"
RULES = [f"CRY00{i}" for i in range(1, 6)]
TAG_RE = re.compile(r"^\s*// EXPECT: (CRY00[1-5]|NONE)$")
ANY_EXPECT_RE = re.compile(r"EXPECT")
NAMESPACE_RE = re.compile(r"^namespace\s+([\w.]+)\s*[;{]", re.MULTILINE)
TYPE_DECL_RE = re.compile(
    r"^\s*(?:(?:public|internal|private|protected|static|sealed|abstract|partial|readonly)\s+)*"
    r"(?:class|record|interface|enum|struct)\s+\w+",
    re.MULTILINE,
)


def is_code(line: str) -> bool:
    s = line.strip()
    return bool(s) and not s.startswith("//")


def check_file(path: Path, errors: list[str]) -> dict:
    rel = path.relative_to(ROOT).as_posix()
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    tags: list[tuple[int, str]] = []  # (1-based line of tag, rule)

    for i, line in enumerate(lines):
        if not ANY_EXPECT_RE.search(line):
            continue
        m = TAG_RE.match(line.rstrip())
        if not m:
            errors.append(f"{rel}:{i + 1}: malformed or stray EXPECT text: {line.strip()!r}")
            continue
        tags.append((i + 1, m.group(1)))

    cry_tags = [(n, r) for n, r in tags if r != "NONE"]
    none_tags = [(n, r) for n, r in tags if r == "NONE"]
    clean = bool(none_tags)

    if clean:
        if lines[0].rstrip() != "// EXPECT: NONE":
            errors.append(f"{rel}: clean file must start with '// EXPECT: NONE'")
        if len(none_tags) != 1 or none_tags[0][0] != 1:
            errors.append(f"{rel}: NONE tag must appear exactly once, on line 1")
        if cry_tags:
            errors.append(f"{rel}: clean file also carries CRY tags at lines {[n for n, _ in cry_tags]}")
    elif not cry_tags:
        errors.append(f"{rel}: vulnerable file has no EXPECT tag")

    # Each CRY tag must be followed (through any stacked tags) by a code line; stacks must not repeat a rule.
    targets: list[tuple[int, list[str]]] = []
    i = 0
    while i < len(lines):
        m = TAG_RE.match(lines[i].rstrip())
        if not m or m.group(1) == "NONE":
            i += 1
            continue
        stack = []
        while i < len(lines) and (m := TAG_RE.match(lines[i].rstrip())) and m.group(1) != "NONE":
            stack.append(m.group(1))
            i += 1
        if i >= len(lines) or not is_code(lines[i]):
            got = lines[i].strip() if i < len(lines) else "<EOF>"
            errors.append(f"{rel}:{i + 1}: tag stack {stack} is not followed by a code line (got {got!r})")
        if len(stack) != len(set(stack)):
            errors.append(f"{rel}:{i + 1}: stacked tags repeat a rule: {stack}")
        targets.append((i + 1, stack))

    return {
        "file": rel,
        "folder": rel.split("/")[0],
        "clean": clean,
        "lines": len(lines),
        "tags": [r for _, r in cry_tags],
        "targets": targets,
        "types": len(TYPE_DECL_RE.findall(text)),
        "namespaces": NAMESPACE_RE.findall(text),
    }


def main() -> int:
    errors: list[str] = []

    stray = [p for p in ROOT.rglob("*") if p.is_file() and p.suffix != ".cs"]
    for p in stray:
        errors.append(f"non-.cs file inside corpus: {p.relative_to(ROOT).as_posix()}")

    results = [check_file(p, errors) for p in sorted(ROOT.rglob("*.cs"))]
    by_folder: dict[str, list[dict]] = {}
    for r in results:
        by_folder.setdefault(r["folder"], []).append(r)

    if len(results) != 60:
        errors.append(f"expected 60 files, found {len(results)}")

    for rule in RULES:
        files = by_folder.get(rule, [])
        vuln = [f for f in files if not f["clean"]]
        clean = [f for f in files if f["clean"]]
        if (len(vuln), len(clean)) != (6, 4):
            errors.append(f"{rule}: expected 6 vulnerable + 4 clean, found {len(vuln)} + {len(clean)}")
        for f in vuln:
            if rule not in f["tags"]:
                errors.append(f"{f['file']}: vulnerable file in {rule}/ has no {rule} tag")

    realistic = by_folder.get("Realistic", [])
    if len(realistic) != 10:
        errors.append(f"Realistic: expected 10 files, found {len(realistic)}")
    for f in realistic:
        if not 80 <= f["lines"] <= 150:
            errors.append(f"{f['file']}: {f['lines']} lines, expected 80-150")
        if f["types"] < 2:
            errors.append(f"{f['file']}: only {f['types']} type declaration(s), expected several")
    if sum(f["clean"] for f in realistic) < 3:
        errors.append("Realistic: fewer than 3 fully clean files")
    if not any(len(set(f["tags"])) > 1 for f in realistic):
        errors.append("Realistic: no file mixes more than one rule")

    ns = Counter(n for r in results for n in r["namespaces"])
    for name, count in ns.items():
        if count > 1:
            errors.append(f"namespace {name} declared in {count} files")
    for r in results:
        if len(r["namespaces"]) != 1:
            errors.append(f"{r['file']}: expected exactly one namespace, found {r['namespaces']}")

    if "--json" in sys.argv:
        print(json.dumps(results, indent=2))
        return 1 if errors else 0

    # Human-readable report
    print(f"{'file':<48} {'kind':<6} {'lines':>5}  tags")
    for r in results:
        kind = "clean" if r["clean"] else "vuln"
        print(f"{r['file']:<48} {kind:<6} {r['lines']:>5}  {', '.join(r['tags']) or '-'}")

    print("\nTag counts per rule (rule folder / Realistic / total):")
    for rule in RULES:
        in_rule = sum(r["tags"].count(rule) for r in results if r["folder"] in RULES)
        in_real = sum(r["tags"].count(rule) for r in realistic)
        print(f"  {rule}: {in_rule:>2} / {in_real:>2} / {in_rule + in_real:>2}")
    total = sum(len(r["tags"]) for r in results)
    print(f"  total CRY tags: {total}; clean files: {sum(r['clean'] for r in results)}; "
          f"vulnerable files: {sum(not r['clean'] for r in results)}")

    if errors:
        print(f"\nFAILED with {len(errors)} problem(s):")
        for e in errors:
            print("  - " + e)
        return 1
    print("\nAll checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
