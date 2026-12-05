"""tools/corpus_lock.py için birim testleri. Gerçek corpus'a dokunmaz, geçici klasörde çalışır."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import corpus_lock  # noqa: E402


def make_repo(tmp_path: Path) -> Path:
    (tmp_path / "tests" / "Corpus" / "CRY001").mkdir(parents=True)
    (tmp_path / "tests" / "Corpus" / "CRY001" / "A.cs").write_bytes(b"class A {}\n")
    (tmp_path / "tests" / "CorpusBuild").mkdir()
    (tmp_path / "tests" / "CorpusBuild" / "X.csproj").write_bytes(b"<Project/>\n")
    return tmp_path


def test_build_folders_are_excluded(tmp_path):
    entries = corpus_lock.collect(make_repo(tmp_path))
    assert list(entries) == ["tests/Corpus/CRY001/A.cs"]


def test_crlf_and_lf_give_same_digest(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"x\r\ny\r\n")
    b.write_bytes(b"x\ny\n")
    assert corpus_lock.file_digest(a) == corpus_lock.file_digest(b)


def test_write_then_check_passes(tmp_path):
    root = make_repo(tmp_path)
    lock = root / "tests" / "corpus.lock"
    assert corpus_lock.main(["--write"], root, lock) == 0
    assert corpus_lock.main(["--check"], root, lock) == 0


def test_check_detects_change_add_and_delete(tmp_path):
    root = make_repo(tmp_path)
    lock = root / "tests" / "corpus.lock"
    corpus_lock.main(["--write"], root, lock)
    (root / "tests" / "Corpus" / "CRY001" / "A.cs").write_bytes(b"class A { int x; }\n")
    (root / "tests" / "Corpus" / "CRY001" / "B.cs").write_bytes(b"class B {}\n")
    assert corpus_lock.main(["--check"], root, lock) == 1
    problems = corpus_lock.diff(corpus_lock.parse_lock(lock.read_text()), corpus_lock.collect(root))
    assert problems == ["eklenmiş: tests/Corpus/CRY001/B.cs", "değişmiş: tests/Corpus/CRY001/A.cs"]


def test_missing_lock_fails(tmp_path):
    root = make_repo(tmp_path)
    assert corpus_lock.main(["--check"], root, root / "yok.lock") == 1
