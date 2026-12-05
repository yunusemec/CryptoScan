#!/usr/bin/env python3
"""Hold-out corpus v3 etiket doğrulayıcısı.

Kullanım:
    python validate_corpus.py                 # ./tests/CorpusV3 doğrula
    python validate_corpus.py --root <dizin>  # başka bir kopyayı doğrula
    python validate_corpus.py --selftest      # bilerek bozulmuş kopyalar üzerinde dene

Kontroller:
  * her `// EXPECT: CRY00X` etiketinin altında (ardışık etiketler atlandıktan sonra) bir KOD satırı var
    (boş satır, yorum satırı ya da dosya sonu kabul edilmez)
  * `// EXPECT: NONE` yalnızca ilk satırda; NONE dosyasında başka etiket yok
  * her dosya ya temiz (ilk satır NONE) ya da en az bir CRY etiketi taşıyor
  * EXPECT içeren ama biçimi bozuk satırlar hata
  * aynı satır için aynı kural iki kez etiketlenmemiş
  * dağılım: kural klasörü başına 6 hatalı + 4 temiz, hatalı dosyalar klasör kuralını içeriyor;
    Realistic/ 10 dosya, en az 3 temiz, 80-150 satır; toplam 60 dosya; klasörde yalnızca .cs
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_ROOT = HERE.parent / "CorpusV3"  # depoya alındıktan sonra: tests/CorpusV3Build -> tests/CorpusV3

TAG_RE = re.compile(r"^\s*// EXPECT: (CRY00[1-5]|NONE)\s*$")
LOOSE_RE = re.compile(r"\bEXPECT\b")  # büyük harf EXPECT geçen ama TAG_RE'ye uymayan her satır bozuk sayılır
RULES = [f"CRY00{i}" for i in range(1, 6)]


def is_comment_or_blank(line: str) -> bool:
    s = line.strip()
    return not s or s.startswith("//") or s.startswith("/*") or s.startswith("*")


def check_file(path: Path) -> tuple[list[str], list[str], bool]:
    """Returns (errors, cry_tags, is_clean)."""
    errors: list[str] = []
    tags: list[str] = []
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    if not lines:
        return [f"{path}: boş dosya"], [], False

    none_first = TAG_RE.match(lines[0]) is not None and TAG_RE.match(lines[0]).group(1) == "NONE"

    i = 0
    while i < len(lines):
        line = lines[i]
        m = TAG_RE.match(line)
        if m is None:
            if LOOSE_RE.search(line):
                errors.append(f"{path}:{i + 1}: bozuk EXPECT etiketi: {line.strip()!r}")
            i += 1
            continue

        kind = m.group(1)
        if kind == "NONE":
            if i != 0:
                errors.append(f"{path}:{i + 1}: NONE yalnızca ilk satırda olabilir")
            i += 1
            continue

        # ardışık CRY etiket bloğu
        block_start = i
        block: list[str] = []
        while i < len(lines) and (mm := TAG_RE.match(lines[i])) and mm.group(1) != "NONE":
            block.append(mm.group(1))
            i += 1
        dup = [k for k, c in Counter(block).items() if c > 1]
        if dup:
            errors.append(f"{path}:{block_start + 1}: aynı satır için tekrar eden etiket {dup}")
        if i >= len(lines):
            errors.append(f"{path}:{block_start + 1}: etiketin altında satır yok (dosya sonu)")
        elif is_comment_or_blank(lines[i]):
            errors.append(f"{path}:{block_start + 1}: etiketin altındaki satır kod değil: {lines[i].strip()!r}")
        tags.extend(block)

    if none_first and tags:
        errors.append(f"{path}: NONE ile işaretli dosyada CRY etiketleri var: {tags}")
    if not none_first and not tags:
        errors.append(f"{path}: ne NONE ne de CRY etiketi var")

    return errors, tags, none_first and not tags


def validate(root: Path, quiet: bool = False) -> list[str]:
    errors: list[str] = []
    if not root.is_dir():
        return [f"{root}: klasör yok"]

    for p in root.rglob("*"):
        if p.is_file() and p.suffix != ".cs":
            errors.append(f"{p}: tests/CorpusV3 içinde .cs dışı dosya")

    files = sorted(root.rglob("*.cs"))
    per_rule_tags: Counter[str] = Counter()
    summary: list[str] = []

    for folder in RULES + ["Realistic"]:
        folder_files = sorted((root / folder).glob("*.cs")) if (root / folder).is_dir() else []
        bad = clean = 0
        for f in folder_files:
            ferr, tags, is_clean = check_file(f)
            errors.extend(ferr)
            per_rule_tags.update(tags)
            if is_clean:
                clean += 1
            elif tags:
                bad += 1
                if folder in RULES and folder not in tags:
                    errors.append(f"{f}: {folder} klasöründe ama {folder} etiketi yok")
            if folder == "Realistic":
                n = len(f.read_text(encoding="utf-8-sig").splitlines())
                if not 80 <= n <= 150:
                    errors.append(f"{f}: gerçekçi dosya {n} satır (80-150 bekleniyor)")
        summary.append(f"  {folder:<10} dosya={len(folder_files):>2}  hatalı={bad:>2}  temiz={clean:>2}")

        if folder in RULES and (bad, clean) != (6, 4):
            errors.append(f"{folder}: 6 hatalı + 4 temiz bekleniyor, bulunan {bad} + {clean}")
        if folder == "Realistic" and (len(folder_files) != 10 or clean < 3):
            errors.append(f"Realistic: 10 dosya / >=3 temiz bekleniyor, bulunan {len(folder_files)} / {clean}")

    known = {f for folder in RULES + ["Realistic"] for f in (root / folder).glob("*.cs")}
    for f in files:
        if f not in known:
            errors.append(f"{f}: beklenmeyen konum")
    if len(files) != 60:
        errors.append(f"toplam 60 dosya bekleniyor, bulunan {len(files)}")

    if not quiet:
        print(f"Kök: {root}")
        print("\n".join(summary))
        print("  Etiketler: " + ", ".join(f"{r}={per_rule_tags[r]}" for r in RULES)
              + f"  (toplam {sum(per_rule_tags.values())})")
    return errors


# ---------------------------------------------------------------- self-test
def _mutate(path: Path, fn) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(fn(lines)) + "\n", encoding="utf-8")


def _first_tag_index(lines: list[str]) -> int:
    return next(i for i, l in enumerate(lines) if "// EXPECT: CRY" in l)


MUTATIONS = {
    "etiket altına boş satır": ("CRY001/ChecksumHelper.cs",
                                lambda L: L[:_first_tag_index(L) + 1] + [""] + L[_first_tag_index(L) + 1:]),
    "etiket altına yorum satırı": ("CRY002/LegacyBlobCipher.cs",
                                   lambda L: L[:_first_tag_index(L) + 1] + ["            // note"] + L[_first_tag_index(L) + 1:]),
    "NONE ilk satırdan kaydırıldı": ("CRY001/ContentFingerprint.cs", lambda L: L[1:3] + [L[0]] + L[3:]),
    "hatalı dosyadan etiketler silindi": ("CRY003/ConfigBackupCrypto.cs",
                                          lambda L: [l for l in L if "EXPECT" not in l]),
    "bozuk etiket biçimi": ("CRY004/SmsLoginCode.cs",
                            lambda L: [l.replace("// EXPECT: CRY004", "// EXPECT CRY04") for l in L]),
    "temiz dosyaya CRY etiketi": ("CRY005/WebhookSignature.cs",
                                  lambda L: L[:5] + ["// EXPECT: CRY005"] + L[5:]),
    "dosya sonunda etiket": ("CRY005/PayoutInstructionSigner.cs", lambda L: L + ["// EXPECT: CRY005"]),
    "tekrarlanan etiket": ("CRY001/ArchiveEntryIndex.cs",
                           lambda L: L[:_first_tag_index(L)] + [L[_first_tag_index(L)]] + L[_first_tag_index(L):]),
    "klasör kuralı eksik": ("CRY002/SaveGameReader.cs",
                            lambda L: [l.replace("CRY002", "CRY001") for l in L]),
    "temiz dosya sayısı bozuldu (NONE silindi)": ("CRY003/SecretsBootstrap.cs", lambda L: L[1:]),
}


def selftest() -> int:
    tmp = HERE / ".selftest_tmp"
    failures = 0
    try:
        if tmp.exists():
            shutil.rmtree(tmp)
        shutil.copytree(DEFAULT_ROOT, tmp)
        # bozulmamış kopyadaki hatalar taban çizgisi; mutasyon ancak YENİ bir hata üretirse yakalanmış sayılır
        baseline = set(validate(tmp, quiet=True))
        print(f"[selftest] bozulmamış kopya: {'TEMİZ' if not baseline else f'{len(baseline)} HATA'}")
        if baseline:
            failures += 1
        for name, (rel, fn) in MUTATIONS.items():
            if tmp.exists():
                shutil.rmtree(tmp)
            shutil.copytree(DEFAULT_ROOT, tmp)
            _mutate(tmp / rel, fn)
            errs = [e for e in validate(tmp, quiet=True) if e not in baseline]
            ok = bool(errs)
            failures += 0 if ok else 1
            first = errs[0].replace(str(tmp), "<kopya>") if errs else "-"
            print(f"[selftest] {'YAKALANDI ' if ok else 'KAÇIRILDI'} {name:<42} -> {first}")
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)
    print(f"[selftest] sonuç: {'BAŞARILI' if failures == 0 else f'{failures} BAŞARISIZ'}")
    return 0 if failures == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    errs = validate(args.root.resolve())
    for e in errs:
        print("HATA:", e)
    print("SONUÇ:", "GEÇTİ" if not errs else f"{len(errs)} hata")
    return 0 if not errs else 1


if __name__ == "__main__":
    sys.exit(main())
