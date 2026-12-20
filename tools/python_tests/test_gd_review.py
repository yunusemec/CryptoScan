"""tools/gd_review.py için birim testleri."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import gd_review  # noqa: E402


@pytest.mark.parametrize("path,expected", [
    ("src/Core/Billing/UserLicense.cs", "uretim"),
    ("test/Billing.IntegrationTest/Factory.cs", "test-ornek"),
    ("Duplicati/UnitTest/X.cs", "test-ornek"),
    ("Source/MQTTnet.Tests.Extensions.Socks5/Helper.cs", "test-ornek"),
    ("samples/CustomUserApi/Program.cs", "test-ornek"),
    ("sandbox/OpenIddict.Sandbox.Client/Program.cs", "test-ornek"),
    ("src/Latest/Contest/X.cs", "uretim"),          # "Contest" bir test klasörü değil
    ("src/Socks5TestHelper.cs", "uretim"),          # dosya adına bakılmaz
])
def test_context_of(path, expected):
    assert gd_review.context_of(path) == expected


def test_parse_labels_rejects_bad_input():
    with pytest.raises(ValueError):
        gd_review.parse_labels("G001|OK|neden")
    with pytest.raises(ValueError):
        gd_review.parse_labels("G001|TP|")
    with pytest.raises(ValueError):
        gd_review.parse_labels("G001|TP|a\nG001|FP|b")


def test_merge_requires_every_finding_labelled():
    findings = [{"id": "G001", "file": "a.cs", "rule": "CRY001"}, {"id": "G002", "file": "b.cs", "rule": "CRY001"}]
    with pytest.raises(ValueError):
        gd_review.merge(findings, {"G001": ("TP", "x")})


def test_summary_precision_and_worst_case():
    rows = [
        {"rule": "CRY003", "context": "uretim", "verdict": v}
        for v in ("TP", "TP", "TP", "FP", "BELIRSIZ")
    ]
    s = {(r["rule"], r["context"]): r for r in gd_review.summarize(rows)}
    assert s[("CRY003", "uretim")]["precision"] == "0.750"
    assert s[("CRY003", "uretim")]["precision_worst"] == "0.600"
    assert s[("CRY001", "uretim")]["precision"] == ""


def test_control_sample_is_reproducible_and_ten_percent():
    rows = [{"id": f"G{i:03d}"} for i in range(1, 315)]
    a = gd_review.control_sample(rows, 0.10, 7)
    b = gd_review.control_sample(rows, 0.10, 7)
    assert [r["id"] for r in a] == [r["id"] for r in b]
    assert len(a) == 32


def test_blind_copy_hides_verdict():
    row = {"id": "G001", "name": "r", "file": "a.cs", "line": "1", "rule": "CRY001", "algorithm": "MD5",
           "message": "m", "context": "uretim", "verdict": "TP", "note": "gizli"}
    blind = gd_review.blind_copy(row)
    assert "verdict" not in blind and "note" not in blind
    assert blind["kontrol_karari"] == ""
