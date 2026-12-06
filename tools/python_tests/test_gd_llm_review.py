import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gd_llm_review as g  # noqa: E402


def _labeled():
    rows = [
        ("G1", "a", "src/K.cs", 10, "CRY003", "FP", "uretim"),
        ("G2", "a", "src/K.cs", 20, "CRY003", "TP", "uretim"),
        ("G3", "b", "tests/T.cs", 5, "CRY003", "TP", "test-ornek"),
        ("G4", "b", "src/R.cs", 7, "CRY001", "TP", "uretim"),
    ]
    return {
        (n, f, l, r): {"id": i, "name": n, "file": f, "line": str(l), "rule": r, "verdict": v, "context": c}
        for i, n, f, l, r, v, c in rows
    }


def _decision(name, question, file, line, label, action, rule="CRY003"):
    return {"name": name, "question": question, "ruleId": rule, "file": file, "line": line,
            "label": label, "action": action, "reason": "r", "subject": "rnd.Next()"}


def test_review_counts_removed_findings_by_manual_verdict():
    decisions = [
        _decision("a", "SecretVerification", "src/K.cs", 10, "not_secret", "removed"),
        _decision("a", "SecretVerification", "src/K.cs", 20, "secret", "kept"),
        _decision("b", "WeakRandomPurpose", "src/Otp.cs", 3, "security", "added", "CRY004"),
        _decision("b", "WeakRandomPurpose", "src/Ui.cs", 4, "not_security", "kept", "CRY004"),
    ]
    verification, summary, additions = g.review(_labeled(), decisions)

    assert [row["verdict"] for row in verification] == ["FP", "TP"]
    table = {row["kume"]: row for row in summary}
    assert (table["tum_cry003_once"]["TP"], table["tum_cry003_once"]["FP"]) == (2, 1)
    assert table["dusurulen"]["FP"] == 1 and table["dusurulen"]["TP"] == 0
    assert table["tum_cry003_once"]["kesinlik"] == "0.667"
    assert table["tum_cry003_sonra"]["kesinlik"] == "1.000"
    assert [(a["id"], a["file"], a["verdict"]) for a in additions] == [("L001", "src/Otp.cs", "")]


def test_review_rejects_verification_without_manual_label():
    decisions = [_decision("a", "SecretVerification", "src/Other.cs", 1, "secret", "kept")]
    with pytest.raises(ValueError):
        g.review(_labeled(), decisions)


def test_main_writes_outputs(tmp_path):
    labeled = tmp_path / "labeled.csv"
    labeled.write_text(
        "id,name,file,line,rule,algorithm,message,verdict,note,context\n"
        "G1,a,src/K.cs,10,CRY003,,m,FP,n,uretim\n", encoding="utf-8")
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "a_log.jsonl").write_text(
        json.dumps(_decision("x", "SecretVerification", "src/K.cs", 10, "not_secret", "removed")) + "\n",
        encoding="utf-8")

    assert g.main(["--labeled", str(labeled), "--logs", str(logs), "--out", str(tmp_path / "out")]) == 0
    assert (tmp_path / "out" / "cry003_ozet.csv").read_text(encoding="utf-8").splitlines()[-1].startswith("tum_cry003_sonra,0,0,0")
