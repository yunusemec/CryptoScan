"""tools/gd_collect.py için birim testleri (ağ ve dotnet gerektirmez)."""
from __future__ import annotations

import csv
from datetime import datetime
import json
from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import gd_collect  # noqa: E402

VALID_SHA_1 = "a" * 40
VALID_SHA_2 = "0123456789abcdef0123456789abcdef01234567"


def _write_toml(tmp_path: Path, text: str, name: str = "gd.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _valid_toml() -> str:
    return f"""
[scan]
cli_project = "src/CryptoScan.Cli"
configuration = "Release"
timeout_s = 120
cbom = true

[[repo]]
name = "alpha"
url = "https://github.com/example/alpha"
commit = "{VALID_SHA_1}"
stars = 500
reason = "Örnek web API projesi"

[[repo]]
name = "beta"
url = "https://github.com/example/beta"
commit = "{VALID_SHA_2.upper()}"
stars = 1200
reason = "Örnek masaüstü uygulaması"
"""


def test_load_valid_config(tmp_path: Path):
    path = _write_toml(tmp_path, _valid_toml())
    cfg = gd_collect.load_config(path)

    assert cfg.scan.cli_project == "src/CryptoScan.Cli"
    assert cfg.scan.configuration == "Release"
    assert cfg.scan.timeout_s == 120.0
    assert cfg.scan.cbom is True
    assert len(cfg.repos) == 2
    assert cfg.repos[0].name == "alpha"
    assert cfg.repos[0].commit == VALID_SHA_1
    # Büyük harfli SHA küçük harfe normalize edilmeli.
    assert cfg.repos[1].commit == VALID_SHA_2


@pytest.mark.parametrize(
    "bad_sha",
    [
        "abc1234",  # kısa SHA
        "a" * 39,  # 39 hane
        "a" * 41,  # 41 hane
        "g" * 40,  # geçersiz onaltılık karakter
        "",  # boş
    ],
)
def test_config_rejects_non_40_hex_sha(tmp_path: Path, bad_sha: str):
    text = f"""
[scan]
cli_project = "src/CryptoScan.Cli"
configuration = "Release"
timeout_s = 60
cbom = true

[[repo]]
name = "alpha"
url = "https://github.com/example/alpha"
commit = "{bad_sha}"
stars = 300
reason = "Test"
"""
    path = _write_toml(tmp_path, text)
    with pytest.raises(gd_collect.ConfigError, match="commit"):
        gd_collect.load_config(path)


@pytest.mark.parametrize("missing_key", ["name", "url", "commit", "stars", "reason"])
def test_config_rejects_missing_repo_field(tmp_path: Path, missing_key: str):
    fields = {
        "name": '"alpha"',
        "url": '"https://github.com/example/alpha"',
        "commit": f'"{VALID_SHA_1}"',
        "stars": "300",
        "reason": '"Test"',
    }
    del fields[missing_key]
    repo_block = "\n".join(f"{k} = {v}" for k, v in fields.items())
    text = f"""
[scan]
cli_project = "src/CryptoScan.Cli"
configuration = "Release"
timeout_s = 60
cbom = true

[[repo]]
{repo_block}
"""
    path = _write_toml(tmp_path, text)
    with pytest.raises(gd_collect.ConfigError, match=missing_key):
        gd_collect.load_config(path)


@pytest.mark.parametrize("missing_scan_key", ["cli_project", "configuration", "timeout_s", "cbom"])
def test_config_rejects_missing_scan_field(tmp_path: Path, missing_scan_key: str):
    scan_fields = {
        "cli_project": '"src/CryptoScan.Cli"',
        "configuration": '"Release"',
        "timeout_s": "60",
        "cbom": "true",
    }
    del scan_fields[missing_scan_key]
    scan_block = "\n".join(f"{k} = {v}" for k, v in scan_fields.items())
    text = f"""
[scan]
{scan_block}

[[repo]]
name = "alpha"
url = "https://github.com/example/alpha"
commit = "{VALID_SHA_1}"
stars = 300
reason = "Test"
"""
    path = _write_toml(tmp_path, text)
    with pytest.raises(gd_collect.ConfigError, match=missing_scan_key):
        gd_collect.load_config(path)


def test_config_rejects_duplicate_and_unsafe_repo_names(tmp_path: Path):
    dup_toml = f"""
[scan]
cli_project = "src/CryptoScan.Cli"
configuration = "Release"
timeout_s = 60
cbom = false

[[repo]]
name = "same"
url = "https://github.com/example/a"
commit = "{VALID_SHA_1}"
stars = 200
reason = "A"

[[repo]]
name = "same"
url = "https://github.com/example/b"
commit = "{VALID_SHA_2}"
stars = 250
reason = "B"
"""
    with pytest.raises(gd_collect.ConfigError, match="yinelenen"):
        gd_collect.load_config(_write_toml(tmp_path, dup_toml, "dup.toml"))

    unsafe_toml = dup_toml.replace('name = "same"', 'name = "../escape"', 1)
    with pytest.raises(gd_collect.ConfigError, match="geçersiz depo adı"):
        gd_collect.load_config(_write_toml(tmp_path, unsafe_toml, "unsafe.toml"))


def test_select_repos_only_filter(tmp_path: Path):
    cfg = gd_collect.load_config(_write_toml(tmp_path, _valid_toml()))
    selected = gd_collect.select_repos(cfg.repos, "beta, alpha, beta")
    assert [r.name for r in selected] == ["beta", "alpha"]

    with pytest.raises(gd_collect.ConfigError, match="yok"):
        gd_collect.select_repos(cfg.repos, "alpha,yok")


def test_findings_and_cbom_to_metrics_and_review_csv(tmp_path: Path):
    findings_payload = {
        "schema": "cryptoscan/findings/1",
        "tool": {"name": "cryptoscan", "version": "0.1.0"},
        "scan": {"root": "data/gd/alpha", "fileCount": 5, "durationMs": 42, "rules": list(gd_collect.RULE_IDS)},
        "summary": {"total": 3, "byRule": {"CRY001": 1, "CRY002": 1, "CRY005": 1}},
        "findings": [
            {
                "ruleId": "CRY001",
                "file": "src/Hash.cs",
                "line": 12,
                "column": 9,
                "severity": "High",
                "message": "MD5 kullanılıyor.",
                "algorithm": "MD5",
            },
            {
                "ruleId": "CRY002",
                "file": "src/Cipher.cs",
                "line": 27,
                "column": 13,
                "severity": "High",
                "message": "ECB modu güvensiz.",
                "algorithm": "AES-ECB",
            },
            {
                "ruleId": "CRY005",
                "file": "src/Sign.cs",
                "line": 88,
                "column": 5,
                "severity": "Medium",
                "message": "RSA kuantuma dayanıksız.",
                # algorithm isteğe bağlı (null olduğunda JSON'da atlanabilir)
            },
        ],
    }
    cbom_payload = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "cryptographic-asset", "name": "MD5"},
            {"type": "cryptographic-asset", "name": "AES-ECB"},
            {"type": "cryptographic-asset", "name": "RSA"},
            {"type": "cryptographic-asset", "name": "SHA-256"},
        ],
    }

    findings_path = tmp_path / "findings.json"
    cbom_path = tmp_path / "cbom.json"
    findings_path.write_text(json.dumps(findings_payload, ensure_ascii=False), encoding="utf-8")
    cbom_path.write_text(json.dumps(cbom_payload, ensure_ascii=False), encoding="utf-8")

    counts, total, findings = gd_collect.parse_findings_file(findings_path)
    cbom_assets = gd_collect.parse_cbom_assets(cbom_path)

    assert counts == {"CRY001": 1, "CRY002": 1, "CRY003": 0, "CRY004": 0, "CRY005": 1}
    assert total == 3
    assert cbom_assets == 4

    repo = gd_collect.RepoSpec("alpha", "https://github.com/example/alpha", VALID_SHA_1, 500, "Test")
    m_row = gd_collect.build_metrics_row(repo, "ok", 10, 320, 1.546, counts, total, cbom_assets)
    r_rows = gd_collect.build_review_rows(repo.name, findings)

    metrics_csv = tmp_path / "metrics.csv"
    review_csv = tmp_path / "findings_review.csv"
    gd_collect.write_csv(metrics_csv, gd_collect.METRICS_COLUMNS, [m_row])
    gd_collect.write_csv(review_csv, gd_collect.REVIEW_COLUMNS, r_rows)

    with metrics_csv.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        assert tuple(reader.fieldnames or []) == gd_collect.METRICS_COLUMNS
        rows = list(reader)
        assert len(rows) == 1
        assert rows[0]["name"] == "alpha"
        assert rows[0]["commit"] == VALID_SHA_1
        assert rows[0]["status"] == "ok"
        assert rows[0]["cs_files"] == "10"
        assert rows[0]["loc"] == "320"
        assert rows[0]["duration_s"] == "1.55"
        assert rows[0]["CRY001"] == "1"
        assert rows[0]["CRY002"] == "1"
        assert rows[0]["CRY003"] == "0"
        assert rows[0]["CRY004"] == "0"
        assert rows[0]["CRY005"] == "1"
        assert rows[0]["findings_total"] == "3"
        assert rows[0]["cbom_assets"] == "4"

    with review_csv.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        assert tuple(reader.fieldnames or []) == gd_collect.REVIEW_COLUMNS
        rows = list(reader)
        assert len(rows) == 3
        assert rows[0] == {
            "name": "alpha",
            "file": "src/Hash.cs",
            "line": "12",
            "rule": "CRY001",
            "algorithm": "MD5",
            "message": "MD5 kullanılıyor.",
            "verdict": "",
            "note": "",
        }
        assert rows[2]["rule"] == "CRY005"
        assert rows[2]["algorithm"] == ""
        assert rows[2]["verdict"] == ""
        assert rows[2]["note"] == ""


def test_result_dir_naming():
    fixed = datetime(2026, 12, 6, 9, 5, 42)
    assert gd_collect.make_result_dir_name(fixed) == "20261206-090542_gd"
    assert gd_collect.make_result_dir_name(fixed, suffix="deneme") == "20261206-090542_deneme"


def test_count_cs_files_and_loc(tmp_path: Path):
    (tmp_path / "src" / "Sub").mkdir(parents=True)
    (tmp_path / ".git").mkdir()

    (tmp_path / "src" / "A.cs").write_text("using System;\nclass A {}\n", encoding="utf-8")
    (tmp_path / "src" / "Sub" / "B.CS").write_text("class B\n{\n    int x;\n}\n", encoding="utf-8")
    # .cs dışındaki dosyalar ve .git altındakiler sayılmamalı.
    (tmp_path / "src" / "README.md").write_text("satır 1\nsatır 2\n", encoding="utf-8")
    (tmp_path / ".git" / "Ignored.cs").write_text("class Ignored {}\n", encoding="utf-8")

    files, loc = gd_collect.count_cs_files_and_loc(tmp_path)
    assert files == 2
    assert loc == 6


def test_repo_gd_config_is_valid():
    config_path = gd_collect.REPO_ROOT / "configs" / "gd.toml"
    cfg = gd_collect.load_config(config_path)
    assert len(cfg.repos) >= 1

