#!/usr/bin/env python3
"""Gerçek dünya (GD) C# depolarını toplayıp CryptoScan ile tarayan betik.

Her depo config dosyasındaki sabit 40 haneli commit SHA'sında `data/gd/<name>/`
altına getirilir, CryptoScan CLI tek seferde derlenir, ardından her depo için
`scan` ve (açıksa) `cbom` çalıştırılarak çıktılar `results/<yyyyMMdd-HHmmss>_gd/`
klasörüne yazılır (K-21).

Kullanım:
  python tools/gd_collect.py --config configs/gd.toml [--only ad1,ad2] [--skip-clone]
"""
from __future__ import annotations

import argparse
import csv
import ctypes
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time
import tomllib
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
# CryptoScan'in beş kural kimliği (K-05); metrics.csv sütun sırası buna göre kurulur.
RULE_IDS: tuple[str, ...] = ("CRY001", "CRY002", "CRY003", "CRY004", "CRY005")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

METRICS_COLUMNS: tuple[str, ...] = (
    "name",
    "commit",
    "status",
    "cs_files",
    "loc",
    "duration_s",
    *RULE_IDS,
    "findings_total",
    "cbom_assets",
)

REVIEW_COLUMNS: tuple[str, ...] = (
    "name",
    "file",
    "line",
    "rule",
    "algorithm",
    "message",
    "verdict",
    "note",
)


class ConfigError(ValueError):
    """Config dosyasındaki eksik ya da geçersiz alan hatası."""


@dataclass(frozen=True)
class ScanConfig:
    cli_project: str
    configuration: str
    timeout_s: float
    cbom: bool
    data_dir: str = "data/gd"
    results_dir: str = "results"
    run_suffix: str = "gd"


@dataclass(frozen=True)
class RepoSpec:
    name: str
    url: str
    commit: str
    stars: int
    reason: str


@dataclass(frozen=True)
class GdConfig:
    scan: ScanConfig
    repos: tuple[RepoSpec, ...]


def _require_nonempty_str(table: dict[str, Any], key: str, context: str) -> str:
    value = table.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{context}: '{key}' boş olmayan bir metin olmalı.")
    return value.strip()


def _require_bool(table: dict[str, Any], key: str, context: str) -> bool:
    value = table.get(key)
    if not isinstance(value, bool):
        raise ConfigError(f"{context}: '{key}' mantıksal (true/false) olmalı.")
    return value


def _require_positive_number(table: dict[str, Any], key: str, context: str) -> float:
    value = table.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ConfigError(f"{context}: '{key}' sıfırdan büyük bir sayı olmalı.")
    return float(value)


def _require_nonneg_int(table: dict[str, Any], key: str, context: str) -> int:
    value = table.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConfigError(f"{context}: '{key}' negatif olmayan bir tamsayı olmalı.")
    return value


def load_config(path: Path) -> GdConfig:
    """TOML config dosyasını okur ve tüm zorunlu alanları doğrular."""
    if not path.is_file():
        raise ConfigError(f"Config dosyası bulunamadı: {path}")

    with path.open("rb") as fh:
        raw = tomllib.load(fh)

    scan_raw = raw.get("scan")
    if not isinstance(scan_raw, dict):
        raise ConfigError("[scan] bölümü eksik.")

    scan_cfg = ScanConfig(
        cli_project=_require_nonempty_str(scan_raw, "cli_project", "[scan]"),
        configuration=_require_nonempty_str(scan_raw, "configuration", "[scan]"),
        timeout_s=_require_positive_number(scan_raw, "timeout_s", "[scan]"),
        cbom=_require_bool(scan_raw, "cbom", "[scan]"),
        data_dir=(
            _require_nonempty_str(scan_raw, "data_dir", "[scan]")
            if "data_dir" in scan_raw
            else "data/gd"
        ),
        results_dir=(
            _require_nonempty_str(scan_raw, "results_dir", "[scan]")
            if "results_dir" in scan_raw
            else "results"
        ),
        run_suffix=(
            _require_nonempty_str(scan_raw, "run_suffix", "[scan]")
            if "run_suffix" in scan_raw
            else "gd"
        ),
    )

    repos_raw = raw.get("repo")
    if not isinstance(repos_raw, list) or not repos_raw:
        raise ConfigError("En az bir [[repo]] kaydı gerekli.")

    repos: list[RepoSpec] = []
    seen_names: set[str] = set()
    for idx, entry in enumerate(repos_raw, start=1):
        ctx = f"[[repo]] #{idx}"
        if not isinstance(entry, dict):
            raise ConfigError(f"{ctx}: tablo olmalı.")

        name = _require_nonempty_str(entry, "name", ctx)
        if not SAFE_NAME_RE.match(name) or ".." in name:
            raise ConfigError(f"{ctx}: geçersiz depo adı '{name}'.")
        if name in seen_names:
            raise ConfigError(f"{ctx}: yinelenen depo adı '{name}'.")
        seen_names.add(name)

        url = _require_nonempty_str(entry, "url", ctx)
        commit = _require_nonempty_str(entry, "commit", ctx)
        # Tekrarlanabilirlik için tam 40 haneli SHA zorunlu tutulur.
        if not SHA40_RE.match(commit):
            raise ConfigError(
                f"{ctx} ({name}): 'commit' tam 40 haneli onaltılık SHA olmalı, gelen: '{commit}'."
            )

        stars = _require_nonneg_int(entry, "stars", ctx)
        reason = _require_nonempty_str(entry, "reason", ctx)
        repos.append(
            RepoSpec(
                name=name,
                url=url,
                commit=commit.lower(),
                stars=stars,
                reason=reason,
            )
        )

    return GdConfig(scan=scan_cfg, repos=tuple(repos))


def select_repos(repos: Iterable[RepoSpec], only: str | None) -> list[RepoSpec]:
    """--only filtresini uygular; bilinmeyen ad varsa hata verir."""
    repo_list = list(repos)
    if not only:
        return repo_list

    wanted = [item.strip() for item in only.split(",") if item.strip()]
    if not wanted:
        raise ConfigError("--only boş olamaz.")

    by_name = {repo.name: repo for repo in repo_list}
    unknown = [name for name in wanted if name not in by_name]
    if unknown:
        raise ConfigError(f"--only içinde config'te olmayan depo(lar): {', '.join(unknown)}")

    # Tekrar eden adları sırayı koruyarak tekilleştir.
    selected: list[RepoSpec] = []
    seen: set[str] = set()
    for name in wanted:
        if name not in seen:
            seen.add(name)
            selected.append(by_name[name])
    return selected


def make_result_dir_name(now: datetime | None = None, suffix: str = "gd") -> str:
    """Sonuç klasörü adını K-21 biçiminde üretir: <yyyyMMdd-HHmmss>_<ad>."""
    stamp = (now or datetime.now()).strftime("%Y%m%d-%H%M%S")
    return f"{stamp}_{suffix}"


def count_cs_files_and_loc(root: Path) -> tuple[int, int]:
    """Klasördeki tüm .cs dosyalarının sayısını ve toplam satır sayısını hesaplar."""
    cs_files = 0
    total_loc = 0
    for dirpath, dirnames, filenames in os.walk(root):
        # .git altındaki nesneleri dolaşmaya gerek yok.
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for filename in filenames:
            if not filename.lower().endswith(".cs"):
                continue
            cs_files += 1
            file_path = Path(dirpath) / filename
            try:
                text = file_path.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            total_loc += len(text.splitlines())
    return cs_files, total_loc


def parse_findings_file(path: Path) -> tuple[dict[str, int], int, list[dict[str, Any]]]:
    """findings.json dosyasını okuyup kural sayılarını, toplamı ve bulgu listesini döner."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError(f"findings.json içinde 'findings' listesi yok: {path}")

    counts = {rule_id: 0 for rule_id in RULE_IDS}
    findings: list[dict[str, Any]] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("ruleId", ""))
        if rule_id in counts:
            counts[rule_id] += 1
        findings.append(item)

    return counts, len(findings), findings


def parse_cbom_assets(path: Path) -> int:
    """CycloneDX CBOM dosyasındaki kriptografik varlık sayısını components dizisinden sayar."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    components = data.get("components")
    if not isinstance(components, list):
        raise ValueError(f"cbom.json içinde 'components' listesi yok: {path}")
    return len(components)


def build_metrics_row(
    repo: RepoSpec,
    status: str,
    cs_files: int,
    loc: int,
    duration_s: float,
    rule_counts: dict[str, int] | None,
    findings_total: int | None,
    cbom_assets: int | None,
) -> dict[str, Any]:
    """metrics.csv için tek bir depo satırı oluşturur."""
    row: dict[str, Any] = {
        "name": repo.name,
        "commit": repo.commit,
        "status": status,
        "cs_files": cs_files,
        "loc": loc,
        "duration_s": f"{duration_s:.2f}",
    }
    for rule_id in RULE_IDS:
        row[rule_id] = "" if rule_counts is None else rule_counts.get(rule_id, 0)
    row["findings_total"] = "" if findings_total is None else findings_total
    row["cbom_assets"] = "" if cbom_assets is None else cbom_assets
    return row


def build_review_rows(repo_name: str, findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """findings_review.csv için bulgu başına bir satır üretir; verdict ve note boş bırakılır."""
    rows: list[dict[str, Any]] = []
    for finding in findings:
        rows.append(
            {
                "name": repo_name,
                "file": finding.get("file") or "",
                "line": finding.get("line") if finding.get("line") is not None else "",
                "rule": finding.get("ruleId") or "",
                "algorithm": finding.get("algorithm") or "",
                "message": finding.get("message") or "",
                "verdict": "",
                "note": "",
            }
        )
    return rows


def write_csv(path: Path, columns: tuple[str, ...], rows: Iterable[dict[str, Any]]) -> None:
    """Satırları UTF-8 CSV dosyasına yazar."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(columns))
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _run_subprocess(
    cmd: list[str],
    cwd: Path,
    timeout_s: float,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
    )


def _current_head_sha(repo_dir: Path, timeout_s: float) -> str | None:
    if not (repo_dir / ".git").exists():
        return None
    try:
        proc = _run_subprocess(["git", "rev-parse", "HEAD"], cwd=repo_dir, timeout_s=timeout_s)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip().lower()


def ensure_repo_checkout(repo: RepoSpec, target_dir: Path, timeout_s: float) -> tuple[bool, str]:
    """Depoyu yalnızca belirtilen sabit commit'te getirir; zaten doğru commit'teyse dokunmaz."""
    existing_sha = _current_head_sha(target_dir, timeout_s)
    if existing_sha == repo.commit:
        return True, ""

    target_dir.mkdir(parents=True, exist_ok=True)
    stderr_parts: list[str] = []

    try:
        # Depo henüz git deposu değilse başlat.
        if not (target_dir / ".git").exists():
            init_proc = _run_subprocess(["git", "init"], cwd=target_dir, timeout_s=timeout_s)
            if init_proc.stderr:
                stderr_parts.append(init_proc.stderr.strip())
            if init_proc.returncode != 0:
                return False, "\n".join(stderr_parts) or "git init başarısız."

        # origin uzak adresini ayarla ya da güncelle.
        remote_check = _run_subprocess(
            ["git", "remote", "get-url", "origin"], cwd=target_dir, timeout_s=timeout_s
        )
        remote_cmd = (
            ["git", "remote", "set-url", "origin", repo.url]
            if remote_check.returncode == 0
            else ["git", "remote", "add", "origin", repo.url]
        )
        remote_proc = _run_subprocess(remote_cmd, cwd=target_dir, timeout_s=timeout_s)
        if remote_proc.returncode != 0:
            if remote_proc.stderr:
                stderr_parts.append(remote_proc.stderr.strip())
            return False, "\n".join(stderr_parts) or "git remote ayarı başarısız."

        # Sığ indirme ile yalnızca hedef commit'i çek (Windows'ta uzun yolları etkinleştir).
        fetch_proc = _run_subprocess(
            ["git", "-c", "core.longpaths=true", "fetch", "--depth", "1", "origin", repo.commit],
            cwd=target_dir,
            timeout_s=timeout_s,
        )
        if fetch_proc.stderr:
            stderr_parts.append(fetch_proc.stderr.strip())
        if fetch_proc.returncode != 0:
            return False, "\n".join(stderr_parts) or f"git fetch başarısız (kod {fetch_proc.returncode})."

        checkout_proc = _run_subprocess(
            ["git", "-c", "core.longpaths=true", "checkout", "--force", "FETCH_HEAD"],
            cwd=target_dir,
            timeout_s=timeout_s,
        )
        if checkout_proc.stderr:
            stderr_parts.append(checkout_proc.stderr.strip())
        if checkout_proc.returncode != 0:
            return False, "\n".join(stderr_parts) or f"git checkout başarısız (kod {checkout_proc.returncode})."

        actual_sha = _current_head_sha(target_dir, timeout_s)
        if actual_sha != repo.commit:
            stderr_parts.append(f"Beklenen SHA {repo.commit}, elde edilen {actual_sha}.")
            return False, "\n".join(stderr_parts)

        return True, "\n".join(part for part in stderr_parts if part)
    except subprocess.TimeoutExpired:
        stderr_parts.append(f"git işlemi zaman aşımına uğradı ({timeout_s}s).")
        return False, "\n".join(stderr_parts)
    except OSError as exc:
        stderr_parts.append(f"git çalıştırma hatası: {exc}")
        return False, "\n".join(stderr_parts)


def build_cli(repo_root: Path, scan_cfg: ScanConfig) -> None:
    """CryptoScan CLI projesini taramalar öncesinde bir kez derler."""
    cli_path = (repo_root / scan_cfg.cli_project).resolve()
    cmd = ["dotnet", "build", str(cli_path), "-c", scan_cfg.configuration]
    proc = _run_subprocess(cmd, cwd=repo_root, timeout_s=scan_cfg.timeout_s)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"CLI derlemesi başarısız (kod {proc.returncode}):\n{detail}")


def _total_ram_gb() -> float | None:
    """Dış paket kullanmadan sistem toplam RAM miktarını GB cinsinden okur."""
    if sys.platform == "win32":
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return round(stat.ullTotalPhys / (1024**3), 2)
        return None

    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return round(int(parts[1]) / (1024**2), 2)
    return None


def _capture_simple_cmd(cmd: list[str], cwd: Path, timeout_s: float) -> str | None:
    try:
        proc = _run_subprocess(cmd, cwd=cwd, timeout_s=timeout_s)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def collect_env_info(
    repo_root: Path,
    config_path: Path,
    timeout_s: float,
    started_at: str,
    finished_at: str,
    only: str | None,
    skip_clone: bool,
) -> dict[str, Any]:
    """K-21 uyarınca donanım, .NET sürümü ve git durumunu env.json için toplar."""
    git_commit = _capture_simple_cmd(["git", "rev-parse", "HEAD"], repo_root, timeout_s)
    git_status = _capture_simple_cmd(["git", "status", "--porcelain"], repo_root, timeout_s)
    dotnet_version = _capture_simple_cmd(["dotnet", "--version"], repo_root, timeout_s)

    return {
        "os": {
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "cpu": {
            "processor": platform.processor(),
            "logical_cores": os.cpu_count(),
        },
        "ram_gb": _total_ram_gb(),
        "python_version": platform.python_version(),
        "dotnet_version": dotnet_version,
        "git_commit": git_commit,
        "git_clean": None if git_status is None else (git_status == ""),
        "started_at": started_at,
        "finished_at": finished_at,
        "config": str(config_path),
        "only": only,
        "skip_clone": skip_clone,
    }


def scan_single_repo(
    repo: RepoSpec,
    repo_dir: Path,
    out_dir: Path,
    repo_root: Path,
    scan_cfg: ScanConfig,
    skip_clone: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Tek bir depoyu indirir (gerekirse), scan ve cbom çalıştırır, metrik/bulgu satırlarını döner."""
    out_dir.mkdir(parents=True, exist_ok=True)
    stderr_sections: list[str] = []

    if skip_clone:
        if not repo_dir.is_dir():
            msg = f"--skip-clone verildi ancak depo klasörü yok: {repo_dir}"
            (out_dir / "stderr.txt").write_text(msg + "\n", encoding="utf-8")
            row = build_metrics_row(repo, "missing_repo", 0, 0, 0.0, None, None, None)
            return row, []
    else:
        ok, clone_err = ensure_repo_checkout(repo, repo_dir, scan_cfg.timeout_s)
        if clone_err:
            stderr_sections.append(f"[git]\n{clone_err}")
        if not ok:
            (out_dir / "stderr.txt").write_text("\n\n".join(stderr_sections) + "\n", encoding="utf-8")
            row = build_metrics_row(repo, "clone_error", 0, 0, 0.0, None, None, None)
            return row, []

    cs_files, loc = count_cs_files_and_loc(repo_dir)
    cli_path = (repo_root / scan_cfg.cli_project).resolve()
    findings_path = out_dir / "findings.json"
    cbom_path = out_dir / "cbom.json"

    t0 = time.monotonic()
    status = "ok"
    rule_counts: dict[str, int] | None = None
    findings_total: int | None = None
    review_rows: list[dict[str, Any]] = []
    cbom_assets: int | None = None

    # 1) CryptoScan `scan` komutu
    scan_cmd = [
        "dotnet",
        "run",
        "--project",
        str(cli_path),
        "-c",
        scan_cfg.configuration,
        "--no-build",
        "--",
        "scan",
        str(repo_dir),
        "--out",
        str(findings_path),
    ]
    try:
        scan_proc = _run_subprocess(scan_cmd, cwd=repo_root, timeout_s=scan_cfg.timeout_s)
        if scan_proc.stderr.strip():
            stderr_sections.append(f"[scan]\n{scan_proc.stderr.strip()}")
        if scan_proc.returncode != 0:
            status = "scan_error"
            stderr_sections.append(f"[scan]\nÇıkış kodu: {scan_proc.returncode}")
        elif not findings_path.is_file():
            status = "scan_error"
            stderr_sections.append("[scan]\nfindings.json oluşturulamadı.")
        else:
            rule_counts, findings_total, findings = parse_findings_file(findings_path)
            review_rows = build_review_rows(repo.name, findings)
    except subprocess.TimeoutExpired:
        status = "timeout"
        stderr_sections.append(f"[scan]\nZaman aşımı ({scan_cfg.timeout_s}s).")
    except Exception as exc:
        status = "scan_error"
        stderr_sections.append(f"[scan]\nBeklenmeyen hata: {exc}")

    # 2) CryptoScan `cbom` komutu (config'te açıksa ve scan başarılıysa)
    if scan_cfg.cbom and status == "ok":
        cbom_cmd = [
            "dotnet",
            "run",
            "--project",
            str(cli_path),
            "-c",
            scan_cfg.configuration,
            "--no-build",
            "--",
            "cbom",
            str(repo_dir),
            "--out",
            str(cbom_path),
            "--quiet",
        ]
        try:
            cbom_proc = _run_subprocess(cbom_cmd, cwd=repo_root, timeout_s=scan_cfg.timeout_s)
            if cbom_proc.stderr.strip():
                stderr_sections.append(f"[cbom]\n{cbom_proc.stderr.strip()}")
            if cbom_proc.returncode != 0:
                status = "cbom_error"
                stderr_sections.append(f"[cbom]\nÇıkış kodu: {cbom_proc.returncode}")
            elif not cbom_path.is_file():
                status = "cbom_error"
                stderr_sections.append("[cbom]\ncbom.json oluşturulamadı.")
            else:
                cbom_assets = parse_cbom_assets(cbom_path)
        except subprocess.TimeoutExpired:
            status = "cbom_timeout"
            stderr_sections.append(f"[cbom]\nZaman aşımı ({scan_cfg.timeout_s}s).")
        except Exception as exc:
            status = "cbom_error"
            stderr_sections.append(f"[cbom]\nBeklenmeyen hata: {exc}")

    duration_s = time.monotonic() - t0
    stderr_text = "\n\n".join(stderr_sections)
    if stderr_text:
        stderr_text += "\n"
    (out_dir / "stderr.txt").write_text(stderr_text, encoding="utf-8")

    metrics_row = build_metrics_row(
        repo=repo,
        status=status,
        cs_files=cs_files,
        loc=loc,
        duration_s=duration_s,
        rule_counts=rule_counts,
        findings_total=findings_total,
        cbom_assets=cbom_assets,
    )
    return metrics_row, review_rows


def _resolve_path(base: Path, raw: str) -> Path:
    path = Path(raw)
    return path if path.is_absolute() else (base / path)


def run_collection(
    config_path: Path,
    only: str | None = None,
    skip_clone: bool = False,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Toplama ve tarama akışının tamamını çalıştırır ve sonuç klasörünü döner."""
    cfg = load_config(config_path)
    selected = select_repos(cfg.repos, only)

    started_at = datetime.now(timezone.utc).isoformat()
    print(f"CLI derleniyor ({cfg.scan.cli_project}, {cfg.scan.configuration})...")
    build_cli(repo_root, cfg.scan)

    results_root = _resolve_path(repo_root, cfg.scan.results_dir)
    run_dir = results_root / make_result_dir_name(suffix=cfg.scan.run_suffix)
    run_dir.mkdir(parents=True, exist_ok=True)

    # Config dosyasının tam kopyasını sonuç klasörüne sakla (K-21).
    shutil.copy2(config_path, run_dir / "config.toml")

    data_root = _resolve_path(repo_root, cfg.scan.data_dir)
    metrics_rows: list[dict[str, Any]] = []
    all_review_rows: list[dict[str, Any]] = []

    for idx, repo in enumerate(selected, start=1):
        print(f"[{idx}/{len(selected)}] {repo.name} ({repo.commit[:10]})...")
        repo_dir = data_root / repo.name
        out_dir = run_dir / repo.name
        m_row, r_rows = scan_single_repo(
            repo=repo,
            repo_dir=repo_dir,
            out_dir=out_dir,
            repo_root=repo_root,
            scan_cfg=cfg.scan,
            skip_clone=skip_clone,
        )
        metrics_rows.append(m_row)
        all_review_rows.extend(r_rows)
        print(
            f"  durum={m_row['status']} cs={m_row['cs_files']} loc={m_row['loc']} "
            f"bulgu={m_row['findings_total']} cbom={m_row['cbom_assets']} süre={m_row['duration_s']}s"
        )

    write_csv(run_dir / "metrics.csv", METRICS_COLUMNS, metrics_rows)
    write_csv(run_dir / "findings_review.csv", REVIEW_COLUMNS, all_review_rows)

    finished_at = datetime.now(timezone.utc).isoformat()
    env_info = collect_env_info(
        repo_root=repo_root,
        config_path=config_path,
        timeout_s=cfg.scan.timeout_s,
        started_at=started_at,
        finished_at=finished_at,
        only=only,
        skip_clone=skip_clone,
    )
    (run_dir / "env.json").write_text(
        json.dumps(env_info, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"Tamamlandı: {run_dir}")
    return run_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gerçek dünya C# depolarını topla ve CryptoScan ile tara.")
    parser.add_argument("--config", required=True, type=Path, help="TOML config dosyası (ör. configs/gd.toml)")
    parser.add_argument("--only", default=None, help="Yalnızca virgülle ayrılmış bu depo adlarını çalıştır")
    parser.add_argument("--skip-clone", action="store_true", help="git indirmeyi atla, mevcut klasörü tara")
    args = parser.parse_args(argv)

    try:
        run_collection(
            config_path=args.config.resolve(),
            only=args.only,
            skip_clone=args.skip_clone,
        )
        return 0
    except (ConfigError, RuntimeError) as exc:
        print(f"hata: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
