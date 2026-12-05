#!/usr/bin/env python3
"""Corpus kilidi: tests/Corpus*/ altındaki dosyaların SHA-256 listesini yazar ya da denetler.

Kör test disiplininin 1. maddesi (corpus dosyalarına dokunma) böylece CI'da makineyle
denetlenir. Dosya içerikleri okunur ama yorumlanmaz; yalnızca özet alınır.

Kullanım:
  python tools/corpus_lock.py --write   # kilit dosyasını yeniden üret (yalnızca yeni corpus eklenince)
  python tools/corpus_lock.py --check   # kilitle karşılaştır, fark varsa 1 ile çık
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOCK = REPO / "tests" / "corpus.lock"
# Yalnızca etiketli corpus klasörleri; *Build projeleri derleme yardımcısıdır, kilide girmez.
PATTERN = "Corpus*"


def file_digest(path: Path) -> str:
    # Windows'ta CRLF ile çekilen dosyalar da aynı özeti versin diye satır sonlarını LF'e indir.
    data = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def collect(root: Path) -> dict[str, str]:
    tests = root / "tests"
    entries: dict[str, str] = {}
    for corpus in sorted(tests.glob(PATTERN)):
        if not corpus.is_dir() or corpus.name.endswith("Build"):
            continue
        for path in sorted(p for p in corpus.rglob("*") if p.is_file()):
            entries[path.relative_to(root).as_posix()] = file_digest(path)
    return entries


def format_lock(entries: dict[str, str]) -> str:
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(entries.items()))


def parse_lock(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, name = line.split("  ", 1)
        entries[name] = digest
    return entries


def diff(expected: dict[str, str], actual: dict[str, str]) -> list[str]:
    problems = []
    for name in sorted(expected.keys() - actual.keys()):
        problems.append(f"silinmiş: {name}")
    for name in sorted(actual.keys() - expected.keys()):
        problems.append(f"eklenmiş: {name}")
    for name in sorted(expected.keys() & actual.keys()):
        if expected[name] != actual[name]:
            problems.append(f"değişmiş: {name}")
    return problems


def main(argv: list[str] | None = None, root: Path = REPO, lock: Path = LOCK) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    actual = collect(root)
    if args.write:
        lock.write_text(format_lock(actual), encoding="utf-8", newline="\n")
        print(f"{len(actual)} dosya kilitlendi: {lock.relative_to(root).as_posix()}")
        return 0

    if not lock.exists():
        print(f"hata: kilit dosyası yok: {lock}", file=sys.stderr)
        return 1
    problems = diff(parse_lock(lock.read_text(encoding="utf-8")), actual)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print(f"hata: corpus kilitle uyuşmuyor ({len(problems)} fark)", file=sys.stderr)
        return 1
    print(f"corpus kilidi tamam: {len(actual)} dosya")
    return 0


if __name__ == "__main__":
    sys.exit(main())
