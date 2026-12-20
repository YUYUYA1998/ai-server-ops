#!/usr/bin/env python3
"""Minimal declarative atomic release & instant per-batch rollback engine (Python 3.12 stdlib)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import urllib.parse
from typing import Any, Protocol

SCHEMA_VERSION = "1.0"
CONFIG_VERSION = "1.0"
DEFAULT_PROBE_TIMEOUT = 8.0
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9@._-]{1,128}$")
BATCH_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DOMAIN_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$")


class ReleaseError(RuntimeError):
    """Release validation, apply, or rollback failure."""


class ReleaseExecutor(Protocol):
    """Injectable system adapter (production uses systemctl/nginx/HTTPS; tests run 100% offline)."""

    def stop_service(self, unit: str) -> None: ...
    def start_service(self, unit: str) -> None: ...
    def is_service_active(self, unit: str) -> bool: ...
    def nginx_test(self) -> None: ...
    def nginx_reload(self) -> None: ...
    def probe_https(self, url: str, expected_codes: list[int], timeout: float) -> dict[str, Any]: ...


class SystemReleaseExecutor:
    """Default Linux production executor using systemctl, nginx, and stdlib HTTPS."""

    def _run(self, cmd: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            creationflags=CREATE_NO_WINDOW,
        )

    def stop_service(self, unit: str) -> None:
        res = self._run(["systemctl", "stop", unit])
        if res.returncode != 0:
            raise ReleaseError(f"systemctl stop failed: {res.stderr.strip() or res.returncode}")

    def start_service(self, unit: str) -> None:
        res = self._run(["systemctl", "start", unit])
        if res.returncode != 0:
            raise ReleaseError(f"systemctl start failed: {res.stderr.strip() or res.returncode}")

    def is_service_active(self, unit: str) -> bool:
        return self._run(["systemctl", "is-active", "--quiet", unit]).returncode == 0

    def nginx_test(self) -> None:
        res = self._run(["nginx", "-t"])
        if res.returncode != 0:
            raise ReleaseError(f"nginx -t failed: {res.stderr.strip() or res.returncode}")

    def nginx_reload(self) -> None:
        res = self._run(["systemctl", "reload", "nginx"])
        if res.returncode != 0:
            raise ReleaseError(f"nginx reload failed: {res.stderr.strip() or res.returncode}")

    def probe_https(self, url: str, expected_codes: list[int], timeout: float) -> dict[str, Any]:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname
        if not host:
            return {"ok": False, "http_code": None, "error": "missing hostname"}
        port = parsed.port or 443
        target = parsed.path or "/"
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)
        try:
            conn.request("GET", target, headers={"User-Agent": "ai-server-ops/1.0", "Connection": "close"})
            resp = conn.getresponse()
            try:
                code = int(resp.status)
            finally:
                resp.close()
            return {"ok": code in expected_codes, "http_code": code, "error": None if code in expected_codes else f"HTTP {code}"}
        except Exception as exc:
            return {"ok": False, "http_code": None, "error": str(exc)}
        finally:
            conn.close()


def _reject_non_finite_json(val: str) -> Any:
    raise ReleaseError(f"Non-finite JSON constant rejected: {val}")


def _is_reparse_or_symlink_stat(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def ensure_no_reparse_in_chain(raw_path: Path) -> Path:
    abs_str = os.path.abspath(str(raw_path))
    drive, tail = os.path.splitdrive(abs_str)
    cur = (drive + os.sep) if drive else (os.sep if abs_str.startswith(os.sep) else "")
    for part in [p for p in tail.split(os.sep) if p]:
        cur = os.path.join(cur, part) if cur else part
        if os.path.lexists(cur) and _is_reparse_or_symlink_stat(os.lstat(cur)):
            raise ReleaseError(f"Symlink or reparse point rejected: {part}")
    return Path(abs_str)


def ensure_tree_no_symlinks(root: Path) -> None:
    ensure_no_reparse_in_chain(root)
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        for name in list(dirnames) + list(filenames):
            if _is_reparse_or_symlink_stat(os.lstat(os.path.join(dirpath, name))):
                raise ReleaseError(f"Symlink inside directory tree rejected: {name}")


def _is_same_or_subpath(child: Path, parent: Path) -> bool:
    c = os.path.normcase(os.path.abspath(str(child)))
    p = os.path.normcase(os.path.abspath(str(parent)))
    if c == p:
        return True
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def _validate_https_url(url: Any) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ReleaseError("health_url must be a non-empty https:// URL")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ReleaseError("health_url must be https:// without credentials, query, or fragment")
    host = (parsed.hostname or "").lower()
    if not host or host == "localhost" or host.endswith((".localhost", ".local")):
        raise ReleaseError("health_url cannot target localhost or local domains")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ReleaseError("health_url cannot use raw IP literals")
    labels = host.split(".")
    if len(labels) < 2 or not all(DOMAIN_LABEL_RE.match(lb) for lb in labels) or not DOMAIN_TLD_RE.match(labels[-1]):
        raise ReleaseError("health_url has an invalid domain name")
    return url


def sha256_file(path: Path) -> str:
    ensure_no_reparse_in_chain(path)
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def hash_directory_manifest(root: Path) -> dict[str, str]:
    ensure_tree_no_symlinks(root)
    if not root.exists() or not root.is_dir():
        raise ReleaseError(f"Directory does not exist: {root.name}")
    manifest: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        dirnames.sort()
        filenames.sort()
        for fname in filenames:
            full = Path(dirpath) / fname
            manifest[full.relative_to(root).as_posix()] = sha256_file(full)
    return manifest


def sqlite_quick_check(db_path: Path, *, read_only: bool = True) -> None:
    checked = ensure_no_reparse_in_chain(db_path)
    if not checked.is_file():
        raise ReleaseError(f"SQLite file missing: {checked.name}")
    uri = f"{checked.as_uri()}?mode=ro" if read_only else checked.as_uri()
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        row = conn.execute("PRAGMA quick_check").fetchone()
    finally:
        conn.close()
    if not row or str(row[0]).lower() != "ok":
        raise ReleaseError(f"SQLite PRAGMA quick_check failed: {checked.name}")


def atomic_write_bytes(out_path: Path, payload: bytes) -> None:
    abs_out = ensure_no_reparse_in_chain(out_path)
    if os.path.lexists(str(abs_out)):
        st = os.lstat(str(abs_out))
        if _is_reparse_or_symlink_stat(st) or stat.S_ISDIR(st.st_mode):
            raise ReleaseError(f"Refusing to write to symlink or directory: {abs_out.name}")
    abs_out.parent.mkdir(parents=True, exist_ok=True)
    ensure_no_reparse_in_chain(abs_out.parent)

    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=str(abs_out.parent), prefix=".release-kit-", suffix=".tmp", delete=False) as tmp:
            tmp_name = tmp.name
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
        ensure_no_reparse_in_chain(abs_out)
        os.replace(tmp_name, str(abs_out))
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def atomic_write_json(out_path: Path, data: dict[str, Any]) -> None:
    atomic_write_bytes(out_path, (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def read_json_strict(path: Path) -> dict[str, Any]:
    checked = ensure_no_reparse_in_chain(path)
    if not os.path.lexists(str(checked)):
        raise ReleaseError(f"JSON file missing: {checked.name}")
    st = os.lstat(str(checked))
    if _is_reparse_or_symlink_stat(st) or not stat.S_ISREG(st.st_mode):
        raise ReleaseError(f"Not a regular file: {checked.name}")
    raw = checked.read_bytes()
    if raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        raise ReleaseError(f"UTF BOM rejected: {checked.name}")
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_non_finite_json)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"Invalid JSON: {checked.name}") from exc
    if not isinstance(data, dict):
        raise ReleaseError("JSON root must be an object")
    return data


def load_and_validate_deploy_config(config_path: Path) -> dict[str, Any]:
    raw = read_json_strict(config_path)
    if raw.get("config_version") != CONFIG_VERSION:
        raise ReleaseError(f"deploy.json config_version must be {CONFIG_VERSION!r}")
    unit = raw.get("unit")
    if not isinstance(unit, str) or not UNIT_NAME_RE.match(unit):
        raise ReleaseError("Invalid systemd unit name")
    app_name = str(raw.get("app_name") or unit.removesuffix(".service")).strip()

    paths: dict[str, Path] = {}
    for k in ("app_dir", "release_dir", "backup_root", "candidate_dir"):
        v = raw.get(k)
        if not isinstance(v, str) or not v.strip():
            raise ReleaseError(f"deploy.json missing {k}")
        paths[k] = ensure_no_reparse_in_chain(Path(v))

    data_dir = ensure_no_reparse_in_chain(Path(raw["data_dir"])) if raw.get("data_dir") else None
    proxy_file = ensure_no_reparse_in_chain(Path(raw["proxy_file"])) if raw.get("proxy_file") else None
    proxy_candidate = ensure_no_reparse_in_chain(Path(raw["proxy_candidate"])) if raw.get("proxy_candidate") else None
    proxy_sha256: str | None = raw.get("proxy_sha256")
    if proxy_sha256 is not None:
        if not isinstance(proxy_sha256, str) or not SHA256_HEX_RE.match(proxy_sha256):
            raise ReleaseError("proxy_sha256 must be a 64-char hex digest")
        proxy_sha256 = proxy_sha256.lower()

    backup_root = paths["backup_root"]
    protected = [paths["app_dir"], paths["release_dir"], paths["candidate_dir"]]
    if data_dir is not None:
        protected.append(data_dir)
    if proxy_file is not None:
        protected.append(proxy_file.parent)
        if _is_same_or_subpath(proxy_file, backup_root) or _is_same_or_subpath(backup_root, proxy_file):
            raise ReleaseError("backup_root must not overlap proxy_file")
    for pdir in protected:
        if _is_same_or_subpath(backup_root, pdir) or _is_same_or_subpath(pdir, backup_root):
            raise ReleaseError(f"backup_root must not overlap protected directory: {pdir.name}")

    health_url = _validate_https_url(raw.get("health_url"))
    codes = raw.get("expected_codes", [200])
    if not isinstance(codes, list) or not codes or not all(isinstance(c, int) and not isinstance(c, bool) and 100 <= c <= 599 for c in codes):
        raise ReleaseError("Invalid expected_codes")
    sqlite_dbs = raw.get("sqlite_dbs", [])
    if not isinstance(sqlite_dbs, list) or not all(isinstance(x, str) and x.strip() and "/" not in x and "\\" not in x and ".." not in x for x in sqlite_dbs):
        raise ReleaseError("sqlite_dbs must contain plain filenames only")
    if sqlite_dbs and data_dir is None:
        raise ReleaseError("data_dir is required when sqlite_dbs is set")

    return {
        "config_version": CONFIG_VERSION,
        "app_name": app_name,
        "unit": unit,
        "app_dir": paths["app_dir"],
        "release_dir": paths["release_dir"],
        "data_dir": data_dir,
        "backup_root": backup_root,
        "proxy_file": proxy_file,
        "proxy_candidate": proxy_candidate,
        "proxy_sha256": proxy_sha256,
        "candidate_dir": paths["candidate_dir"],
        "health_url": health_url,
        "expected_codes": list(codes),
        "sqlite_dbs": list(sqlite_dbs),
    }


def _copy_dir_no_symlinks(src: Path, dst: Path) -> dict[str, str]:
    ensure_tree_no_symlinks(src)
    shutil.copytree(str(src), str(dst), symlinks=False)
    return hash_directory_manifest(dst)


def _batch_before_dir(cfg: dict[str, Any], batch_id: str) -> Path:
    return ensure_no_reparse_in_chain(cfg["release_dir"].parent / f"before-release-{batch_id}")


def _batch_failed_dir(cfg: dict[str, Any], batch_id: str) -> Path:
    return ensure_no_reparse_in_chain(cfg["release_dir"].parent / f"failed-release-{batch_id}")


def _resolve_batch_dir(cfg: dict[str, Any], batch_dir: Path | None, *, required: bool = True) -> Path | None:
    if batch_dir is not None:
        return ensure_no_reparse_in_chain(batch_dir)
    ptr = cfg["backup_root"] / "latest-batch.json"
    if ptr.exists():
        bpath = read_json_strict(ptr).get("batch_dir")
        if isinstance(bpath, str) and bpath.strip():
            return ensure_no_reparse_in_chain(Path(bpath))
    if required:
        raise ReleaseError("Missing --batch-dir and no latest-batch.json found")
    return None


def cmd_validate(cfg: dict[str, Any]) -> dict[str, Any]:
    rel_m = hash_directory_manifest(cfg["release_dir"])
    cand_m = hash_directory_manifest(cfg["candidate_dir"])
    if not cand_m:
        raise ReleaseError("candidate_dir is empty")
    if cfg["proxy_candidate"] is not None:
        sha = sha256_file(cfg["proxy_candidate"])
        if cfg["proxy_sha256"] and sha != cfg["proxy_sha256"]:
            raise ReleaseError("proxy_candidate SHA-256 mismatch")
    return {"schema_version": SCHEMA_VERSION, "command": "validate", "ok": True, "app_name": cfg["app_name"], "release_files": len(rel_m), "candidate_files": len(cand_m)}


def cmd_prepare(cfg: dict[str, Any], executor: ReleaseExecutor, *, batch_id: str | None = None, now: datetime | None = None) -> dict[str, Any]:
    run_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    bid = batch_id or run_now.strftime("%Y%m%d-%H%M%S")
    if not BATCH_ID_RE.match(bid):
        raise ReleaseError(f"Invalid batch_id: {bid}")

    batch_dir = ensure_no_reparse_in_chain(cfg["backup_root"] / bid)
    before_dir = _batch_before_dir(cfg, bid)
    failed_dir = _batch_failed_dir(cfg, bid)

    # All pre-flight checks run BEFORE stopping the live service
    if batch_dir.exists() or before_dir.exists() or failed_dir.exists():
        raise ReleaseError(f"Batch slot already exists for {bid}")
    base_m = hash_directory_manifest(cfg["release_dir"])
    cand_m = hash_directory_manifest(cfg["candidate_dir"])
    if not cand_m:
        raise ReleaseError("candidate_dir is empty")

    proxy_cand_sha: str | None = None
    if cfg["proxy_candidate"] is not None:
        proxy_cand_sha = sha256_file(cfg["proxy_candidate"])
        if cfg["proxy_sha256"] and proxy_cand_sha != cfg["proxy_sha256"]:
            raise ReleaseError("proxy_candidate SHA-256 mismatch")

    if cfg["proxy_file"] is not None and cfg["proxy_file"].exists():
        ensure_no_reparse_in_chain(cfg["proxy_file"])
    if cfg["data_dir"] is not None and cfg["data_dir"].exists():
        ensure_tree_no_symlinks(cfg["data_dir"])
        for db in cfg["sqlite_dbs"]:
            sqlite_quick_check(cfg["data_dir"] / db, read_only=True)

    executor.stop_service(cfg["unit"])
    if executor.is_service_active(cfg["unit"]):
        raise ReleaseError("Service remained active after stop")

    try:
        batch_dir.mkdir(parents=True, exist_ok=False)
        bk_rel = _copy_dir_no_symlinks(cfg["release_dir"], batch_dir / "release")
        if bk_rel != base_m:
            raise ReleaseError("Backup release SHA-256 mismatch")

        bk_data: dict[str, str] = {}
        sqlite_checked: list[str] = []
        if cfg["data_dir"] is not None and cfg["data_dir"].exists():
            orig_data = hash_directory_manifest(cfg["data_dir"])
            bk_data = _copy_dir_no_symlinks(cfg["data_dir"], batch_dir / "data")
            if bk_data != orig_data:
                raise ReleaseError("Backup data SHA-256 mismatch")
            for db in cfg["sqlite_dbs"]:
                sqlite_quick_check(batch_dir / "data" / db, read_only=True)
                sqlite_checked.append(db)

        bk_proxy_name, bk_proxy_sha = None, None
        if cfg["proxy_file"] is not None and cfg["proxy_file"].exists():
            pdir = batch_dir / "proxy"
            pdir.mkdir(parents=True, exist_ok=True)
            orig_sha = sha256_file(cfg["proxy_file"])
            bk_proxy_name = cfg["proxy_file"].name
            atomic_write_bytes(pdir / bk_proxy_name, cfg["proxy_file"].read_bytes())
            bk_proxy_sha = sha256_file(pdir / bk_proxy_name)
            if bk_proxy_sha != orig_sha:
                raise ReleaseError("Backup proxy SHA-256 mismatch")
    except Exception:
        try:
            executor.start_service(cfg["unit"])
        except Exception:
            pass
        raise

    post_proxy_sha = proxy_cand_sha if (cfg["proxy_file"] is not None and proxy_cand_sha is not None) else bk_proxy_sha
    verified = {
        "schema_version": SCHEMA_VERSION,
        "batch_id": bid,
        "prepared_at": run_now.isoformat(timespec="seconds"),
        "app_name": cfg["app_name"],
        "unit": cfg["unit"],
        "before_release_dir": str(before_dir),
        "failed_release_dir": str(failed_dir),
        "pre_switch_release_sha256": bk_rel,
        "post_switch_release_sha256": cand_m,
        "pre_switch_proxy_sha256": bk_proxy_sha,
        "post_switch_proxy_sha256": post_proxy_sha,
        "baseline_release_sha256": bk_rel,
        "backup_data_sha256": bk_data,
        "backup_proxy_name": bk_proxy_name,
        "backup_proxy_sha256": bk_proxy_sha,
        "candidate_sha256": cand_m,
        "proxy_candidate_sha256": proxy_cand_sha,
        "sqlite_quick_checked": sqlite_checked,
    }
    atomic_write_json(batch_dir / "verified.json", verified)
    atomic_write_json(
        batch_dir / "release-state.json",
        {
            "batch_id": bid,
            "status": "prepared",
            "switched": False,
            "before_release_dir": str(before_dir),
            "failed_release_dir": str(failed_dir),
            "updated_at": verified["prepared_at"],
        },
    )
    atomic_write_json(cfg["backup_root"] / "latest-batch.json", {"batch_id": bid, "batch_dir": str(batch_dir)})
    return {"schema_version": SCHEMA_VERSION, "command": "prepare", "ok": True, "batch_id": bid, "batch_dir": str(batch_dir), "sqlite_quick_checked": sqlite_checked}


def _restore_batch_proxy_if_needed(cfg: dict[str, Any], executor: ReleaseExecutor, bdir: Path, verified: dict[str, Any]) -> bool:
    bk_name = verified.get("backup_proxy_name")
    exp_sha = verified.get("pre_switch_proxy_sha256")
    if cfg["proxy_file"] is None or not isinstance(bk_name, str) or not bk_name:
        return False
    bk_path = bdir / "proxy" / bk_name
    if not bk_path.exists():
        raise ReleaseError("Missing proxy backup for current batch")
    if cfg["proxy_file"].exists() and exp_sha and sha256_file(cfg["proxy_file"]) == exp_sha:
        return False
    atomic_write_bytes(cfg["proxy_file"], bk_path.read_bytes())
    executor.nginx_test()
    executor.nginx_reload()
    return True


def cmd_rollback(cfg: dict[str, Any], executor: ReleaseExecutor, *, batch_dir: Path | None = None, now: datetime | None = None) -> dict[str, Any]:
    run_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    bdir = _resolve_batch_dir(cfg, batch_dir, required=True)
    assert bdir is not None
    verified = read_json_strict(bdir / "verified.json")
    state = read_json_strict(bdir / "release-state.json")

    bid = str(verified["batch_id"])
    before_dir = ensure_no_reparse_in_chain(Path(verified["before_release_dir"]))
    failed_dir = ensure_no_reparse_in_chain(Path(verified["failed_release_dir"]))
    rel_dir = cfg["release_dir"]
    pre_rel_sha = verified["pre_switch_release_sha256"]
    prev_status = str(state.get("status", ""))
    switched = bool(state.get("switched", False))

    executor.stop_service(cfg["unit"])
    already_rolled_back = False
    next_status = "rolled_back"

    if prev_status in ("prepared", "aborted") and not switched and not before_dir.exists():
        if hash_directory_manifest(rel_dir) != pre_rel_sha:
            raise ReleaseError("release_dir does not match current batch pre-switch baseline")
        next_status = "aborted"
        already_rolled_back = prev_status == "aborted"
    elif before_dir.exists():
        if rel_dir.exists():
            if failed_dir.exists():
                shutil.rmtree(str(failed_dir))
            os.rename(str(rel_dir), str(failed_dir))
        os.rename(str(before_dir), str(rel_dir))
        if hash_directory_manifest(rel_dir) != pre_rel_sha:
            raise ReleaseError("Restored release_dir checksum mismatch against batch baseline")
    elif prev_status == "rolled_back":
        if hash_directory_manifest(rel_dir) != pre_rel_sha:
            raise ReleaseError("Idempotent rollback check failed: release_dir drifted from batch baseline")
        already_rolled_back = True
    else:
        raise ReleaseError(f"Batch {bid} in state {prev_status!r} has no per-batch rollback snapshot")

    proxy_restored = _restore_batch_proxy_if_needed(cfg, executor, bdir, verified)
    executor.start_service(cfg["unit"])
    if not executor.is_service_active(cfg["unit"]):
        raise ReleaseError("Service failed to restart after rollback")

    atomic_write_json(
        bdir / "release-state.json",
        {
            "batch_id": bid,
            "status": next_status,
            "switched": False,
            "before_release_dir": str(before_dir),
            "failed_release_dir": str(failed_dir),
            "already_rolled_back": already_rolled_back,
            "updated_at": run_now.isoformat(timespec="seconds"),
        },
    )
    return {"schema_version": SCHEMA_VERSION, "command": "rollback", "ok": True, "batch_id": bid, "status": next_status, "already_rolled_back": already_rolled_back, "proxy_restored": proxy_restored, "database_untouched": True}


def cmd_apply(cfg: dict[str, Any], executor: ReleaseExecutor, *, batch_dir: Path | None = None, probe_timeout: float = DEFAULT_PROBE_TIMEOUT, now: datetime | None = None) -> dict[str, Any]:
    run_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    bdir = _resolve_batch_dir(cfg, batch_dir, required=True)
    assert bdir is not None
    verified = read_json_strict(bdir / "verified.json")
    state = read_json_strict(bdir / "release-state.json")

    bid = str(verified["batch_id"])
    if state.get("status") != "prepared":
        raise ReleaseError(f"Batch {bid} state is {state.get('status')!r}; apply requires 'prepared'")
    if executor.is_service_active(cfg["unit"]):
        raise ReleaseError("Service must be stopped before apply (run prepare first)")

    before_dir = ensure_no_reparse_in_chain(Path(verified["before_release_dir"]))
    failed_dir = ensure_no_reparse_in_chain(Path(verified["failed_release_dir"]))
    if before_dir.exists():
        raise ReleaseError(f"Per-batch slot already exists: {before_dir.name}")
    if hash_directory_manifest(bdir / "release") != verified["pre_switch_release_sha256"]:
        raise ReleaseError("Backup release checksum drift detected")
    if hash_directory_manifest(cfg["release_dir"]) != verified["pre_switch_release_sha256"]:
        raise ReleaseError("Current release_dir drifted from prepare baseline")
    if hash_directory_manifest(cfg["candidate_dir"]) != verified["post_switch_release_sha256"]:
        raise ReleaseError("Candidate directory checksum drift detected")

    os.rename(str(cfg["release_dir"]), str(before_dir))
    try:
        os.rename(str(cfg["candidate_dir"]), str(cfg["release_dir"]))
    except Exception:
        os.rename(str(before_dir), str(cfg["release_dir"]))
        raise

    atomic_write_json(
        bdir / "release-state.json",
        {
            "batch_id": bid,
            "status": "switching",
            "switched": True,
            "before_release_dir": str(before_dir),
            "failed_release_dir": str(failed_dir),
            "updated_at": run_now.isoformat(timespec="seconds"),
        },
    )

    try:
        if cfg["proxy_file"] is not None and cfg["proxy_candidate"] is not None:
            cand_bytes = cfg["proxy_candidate"].read_bytes()
            if verified.get("proxy_candidate_sha256") and hashlib.sha256(cand_bytes).hexdigest() != verified["proxy_candidate_sha256"]:
                raise ReleaseError("Proxy candidate changed after prepare")
            atomic_write_bytes(cfg["proxy_file"], cand_bytes)
            executor.nginx_test()
            executor.nginx_reload()

        executor.start_service(cfg["unit"])
        if not executor.is_service_active(cfg["unit"]):
            raise ReleaseError("Service not active after start")
        probe = executor.probe_https(cfg["health_url"], cfg["expected_codes"], float(probe_timeout))
        if not probe.get("ok"):
            raise ReleaseError(f"Post-release HTTPS probe failed: {probe.get('error') or probe.get('http_code')}")
    except Exception as exc:
        rb = cmd_rollback(cfg, executor, batch_dir=bdir, now=run_now)
        return {"schema_version": SCHEMA_VERSION, "command": "apply", "ok": False, "batch_id": bid, "rolled_back": True, "error": str(exc), "rollback_result": rb}

    atomic_write_json(
        bdir / "release-state.json",
        {
            "batch_id": bid,
            "status": "applied",
            "switched": True,
            "before_release_dir": str(before_dir),
            "failed_release_dir": str(failed_dir),
            "updated_at": run_now.isoformat(timespec="seconds"),
        },
    )
    return {"schema_version": SCHEMA_VERSION, "command": "apply", "ok": True, "batch_id": bid, "rolled_back": False, "probe": probe}


def cmd_verify(cfg: dict[str, Any], executor: ReleaseExecutor, *, batch_dir: Path | None = None, probe_timeout: float = DEFAULT_PROBE_TIMEOUT) -> dict[str, Any]:
    active = executor.is_service_active(cfg["unit"])
    rel_m = hash_directory_manifest(cfg["release_dir"])
    sqlite_ok = []
    if cfg["data_dir"] is not None:
        for db in cfg["sqlite_dbs"]:
            sqlite_quick_check(cfg["data_dir"] / db, read_only=True)
            sqlite_ok.append(db)
    proxy_sha = sha256_file(cfg["proxy_file"]) if (cfg["proxy_file"] is not None and cfg["proxy_file"].exists()) else None
    probe = executor.probe_https(cfg["health_url"], cfg["expected_codes"], float(probe_timeout))

    bdir = _resolve_batch_dir(cfg, batch_dir, required=(batch_dir is not None))
    batch_id: str | None = None
    batch_status: str | None = None
    release_match = True
    proxy_match = True
    batch_consistent = True
    mismatch_reasons: list[str] = []

    if bdir is not None:
        verified = read_json_strict(bdir / "verified.json")
        state = read_json_strict(bdir / "release-state.json")
        raw_v_bid = verified.get("batch_id")
        raw_s_bid = state.get("batch_id")
        batch_id = raw_v_bid.strip() if isinstance(raw_v_bid, str) and raw_v_bid.strip() else None
        state_batch_id = raw_s_bid.strip() if isinstance(raw_s_bid, str) and raw_s_bid.strip() else None
        batch_status = str(state.get("status", ""))
        exp_rel = None
        exp_proxy = None
        if batch_id is None or state_batch_id is None:
            batch_consistent = False
            mismatch_reasons.append("verified.json or release-state.json missing valid batch_id")
        elif batch_id != state_batch_id:
            batch_consistent = False
            mismatch_reasons.append(f"batch_id mismatch: verified={batch_id}, state={state_batch_id}")
        elif batch_status == "applied":
            exp_rel = verified["post_switch_release_sha256"]
            exp_proxy = verified.get("post_switch_proxy_sha256")
        elif batch_status in ("prepared", "rolled_back", "aborted"):
            exp_rel = verified["pre_switch_release_sha256"]
            exp_proxy = verified.get("pre_switch_proxy_sha256")
        else:
            batch_consistent = False
            mismatch_reasons.append(f"batch in unexpected state: {batch_status}")

        if exp_rel is not None and rel_m != exp_rel:
            release_match = False
            mismatch_reasons.append("release_dir manifest does not match batch target")
        if cfg["proxy_file"] is not None and exp_proxy is not None and proxy_sha != exp_proxy:
            proxy_match = False
            mismatch_reasons.append("proxy_file sha256 does not match batch target")

    ok = bool(active and rel_m and probe.get("ok") and batch_consistent and release_match and proxy_match)
    return {
        "schema_version": SCHEMA_VERSION,
        "command": "verify",
        "ok": ok,
        "batch_id": batch_id,
        "batch_status": batch_status,
        "service_active": active,
        "release_files": len(rel_m),
        "release_match": release_match,
        "proxy_match": proxy_match,
        "mismatch_reasons": mismatch_reasons,
        "sqlite_quick_checked": sqlite_ok,
        "proxy_sha256": proxy_sha,
        "probe": probe,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="release_kit.py", description="Minimal atomic release & per-batch idempotent rollback engine.")
    p.add_argument("command", choices=("validate", "prepare", "apply", "rollback", "verify"))
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--batch-dir", type=Path, default=None)
    p.add_argument("--batch-id", type=str, default=None)
    p.add_argument("--timeout", type=float, default=DEFAULT_PROBE_TIMEOUT)
    return p


def main(argv: list[str] | None = None, *, executor: ReleaseExecutor | None = None, now: datetime | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except Exception:
                pass
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    exec_impl = executor or SystemReleaseExecutor()
    try:
        cfg = load_and_validate_deploy_config(args.config)
        if args.command == "validate":
            res = cmd_validate(cfg)
        elif args.command == "prepare":
            res = cmd_prepare(cfg, exec_impl, batch_id=args.batch_id, now=now)
        elif args.command == "apply":
            res = cmd_apply(cfg, exec_impl, batch_dir=args.batch_dir, probe_timeout=args.timeout, now=now)
        elif args.command == "rollback":
            res = cmd_rollback(cfg, exec_impl, batch_dir=args.batch_dir, now=now)
        else:
            res = cmd_verify(cfg, exec_impl, batch_dir=args.batch_dir, probe_timeout=args.timeout)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1
    except (ReleaseError, Exception) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
