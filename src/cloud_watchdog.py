#!/usr/bin/env python3
"""Zero-dependency, 0-Token debounced external watchdog & zero-sudo internal inspector (Python 3.12 stdlib)."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any, Callable

SCHEMA_VERSION = "1.0"
CONFIG_VERSION = "1.0"
STATE_SCHEMA_VERSION = "1.0"
DEFAULT_RETRY_DELAY = 10.0
DEFAULT_COOLDOWN_MINUTES = 120.0
DEFAULT_STALE_AFTER_MINUTES = 150.0
DEFAULT_HTTP_TIMEOUT = 6.0
DEFAULT_SSH_TIMEOUT = 15.0
MAX_PROBE_WORKERS = 4
DISK_HISTORY_RETENTION_DAYS = 30
DISK_ETA_MIN_SPAN_SECONDS = 86400.0
DEFAULT_INTERNAL_LOG_DIRS = ("/var/log", "/tmp", "/var/tmp")
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

LEVEL_RANK = {"green": 0, "yellow": 1, "orange": 2, "red": 3}

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DOMAIN_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$")
SSH_HOST_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_LOG_DIR_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,128}$")
SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,128}$")
ASCII_LETTER_RE = re.compile(r"[A-Za-z]+")

# Comprehensive sensitive scrubbers (IPv4, full & compressed IPv6, keys, tokens, CLI flags, emails, phones, user paths)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_CLOUD_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:AKID[A-Za-z0-9]{8,}|(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"AIza[A-Za-z0-9_-]{35}|sk-[A-Za-z0-9_-]{20,}|"
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,}|"
    r"xox[baprs]-[A-Za-z0-9-]{16,})(?![A-Za-z0-9_])"
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?:--(?:auth-key|api-key|access-token|secret-key|secret-id|client-secret|token|password|passwd|secret)(?:\s*=\s*|\s+)"
    r"|-p(?:\s*=\s*|\s+)(?![/-]))"
    r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s'\",;}{&]+)"
)
_CREDENTIAL_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?:auth[_-]?key|secret[_-]?key|secret[_-]?id|api[_-]?key|access[_-]?token|client[_-]?secret|"
    r"private[_-]?key|password|passwd|secret|token)"
    r"\s*[:=]\s*"
    r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s'\",;}{&]+)"
)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9-]|\.[A-Za-z0-9])"
)
_PATH_SEG = r"[^\s\\/'\"<>|,;=()\[\]}:，。；：]+"
_WIN_USER_PATH_RE = re.compile(rf"(?i)[A-Za-z]:[\\/]Users[\\/]{_PATH_SEG}(?:[\\/]{_PATH_SEG})*")
_POSIX_USER_PATH_RE = re.compile(rf"(?:/Users/|/home/|~/){_PATH_SEG}(?:/{_PATH_SEG})*")
_UNC_PATH_RE = re.compile(rf"\\\\[^\\/\s]+\\{_PATH_SEG}(?:\\{_PATH_SEG})*")
_IPV4_MAPPED_IPV6_RE = re.compile(
    r"(?i)(?:\[)?::ffff:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?:\](?::\d{1,5})?)?"
)
_IPV4_RE = re.compile(
    r"(?<![0-9.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?::\d{1,5})?(?![0-9.])"
)
_IPV6_BRACKET_RE = re.compile(r"\[[0-9A-Fa-f:]{2,39}\](?::\d{1,5})?")
_IPV6_FULL_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])")
_IPV6_COMP_LEFT_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?(?![0-9A-Fa-f:])"
)
_IPV6_COMP_RIGHT_RE = re.compile(
    r"(?<![0-9A-Fa-f:])::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})(?![0-9A-Fa-f:])"
)
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)")
_APPID_10_RE = re.compile(r"(?<!\d)\d{10}(?!\d)")


class ConfigError(ValueError):
    """Invalid CLI arguments, configuration, or state file (exits with code 2)."""


def max_level(*levels: str) -> str:
    best = "green"
    best_rank = 0
    for lv in levels:
        rank = LEVEL_RANK.get(lv)
        if rank is None:
            raise ValueError(f"Unknown alert level: {lv!r}")
        if rank > best_rank:
            best = lv
            best_rank = rank
    return best


def scrub_sensitive(text: str | None) -> str:
    """Scrub private keys, cloud credentials, CLI flags, IPv4, full & compressed IPv6, emails, phones, and user paths."""
    if not text:
        return ""
    s = str(text)
    s = _PRIVATE_KEY_RE.sub("[REDACTED_KEY]", s)
    s = _PRIVATE_KEY_HEADER_RE.sub("[REDACTED_KEY]", s)
    s = _CLOUD_KEY_RE.sub("[REDACTED_TOKEN]", s)
    s = _CLI_SECRET_FLAG_RE.sub("[REDACTED_CREDENTIAL]", s)
    s = _CREDENTIAL_KV_RE.sub("[REDACTED_CREDENTIAL]", s)
    s = _EMAIL_RE.sub("[REDACTED_EMAIL]", s)
    s = _WIN_USER_PATH_RE.sub("[REDACTED_PATH]", s)
    s = _POSIX_USER_PATH_RE.sub("[REDACTED_PATH]", s)
    s = _UNC_PATH_RE.sub("[REDACTED_PATH]", s)
    s = _IPV4_MAPPED_IPV6_RE.sub("[REDACTED_IP]", s)
    s = _IPV4_RE.sub("[REDACTED_IP]", s)
    s = _IPV6_BRACKET_RE.sub("[REDACTED_IP]", s)
    s = _IPV6_FULL_RE.sub("[REDACTED_IP]", s)
    s = _IPV6_COMP_LEFT_RE.sub("[REDACTED_IP]", s)
    s = _IPV6_COMP_RIGHT_RE.sub("[REDACTED_IP]", s)
    s = _PHONE_RE.sub("[REDACTED_PHONE]", s)
    s = _APPID_10_RE.sub("[REDACTED_ID]", s)
    return s


def sanitize_plain_chinese(text: str) -> str:
    """Guarantee plain_summary contains pure Chinese + digits + punctuation with zero ASCII letters [A-Za-z]."""
    cleaned = scrub_sensitive(text)
    cleaned = ASCII_LETTER_RE.sub("", cleaned)
    cleaned = re.sub(r"\s+", "", cleaned)
    return cleaned.strip()


def _reject_non_finite_json(val: str) -> Any:
    raise ConfigError(f"Non-finite JSON constant is not allowed: {val}")


def _is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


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
            raise ConfigError("Symlink or reparse point rejected")
    return Path(abs_str)


def read_json_strict(path: Path, *, allow_missing: bool = False) -> dict[str, Any] | None:
    checked = ensure_no_reparse_in_chain(path)
    if not os.path.lexists(str(checked)):
        if allow_missing:
            return None
        raise ConfigError(f"File not found: {checked.name}")
    st = os.lstat(str(checked))
    if _is_reparse_or_symlink_stat(st) or not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"Path is not a regular file: {checked.name}")
    raw = checked.read_bytes()
    if raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        raise ConfigError(f"UTF BOM is not allowed: {checked.name}")
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_non_finite_json)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Invalid JSON in {checked.name}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"JSON root must be an object: {checked.name}")
    return data


def atomic_write_json(out_path: Path, payload: dict[str, Any]) -> None:
    abs_out = ensure_no_reparse_in_chain(out_path)
    if os.path.lexists(str(abs_out)):
        st = os.lstat(str(abs_out))
        if _is_reparse_or_symlink_stat(st) or stat.S_ISDIR(st.st_mode):
            raise ConfigError("Refusing to write to symlink or directory")
    abs_out.parent.mkdir(parents=True, exist_ok=True)
    ensure_no_reparse_in_chain(abs_out.parent)

    encoded = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(abs_out.parent),
            prefix=".cloud-watchdog-",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_name = tmp.name
            tmp.write(encoded)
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


def validate_https_url(url: Any) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ConfigError("Endpoint URL must be a non-empty https:// string")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ConfigError("Endpoint URL contains whitespace or control characters")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ConfigError("Endpoint URL must be https:// without credentials, query, or fragment")
    host = (parsed.hostname or "").lower()
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".localdomain")):
        raise ConfigError("Endpoint URL cannot point to localhost or local domains")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ConfigError("Endpoint URL must use a domain name, not a raw IP literal")
    labels = host.split(".")
    if len(labels) < 2 or not all(DOMAIN_LABEL_RE.match(lb) for lb in labels) or not DOMAIN_TLD_RE.match(labels[-1]):
        raise ConfigError("Endpoint URL has an invalid domain name")
    return url


def load_targets_config(targets_path: Path) -> dict[str, Any]:
    data = read_json_strict(targets_path, allow_missing=False)
    assert data is not None
    if data.get("config_version") != CONFIG_VERSION:
        raise ConfigError(f"targets config_version must be {CONFIG_VERSION!r}")
    groups = data.get("groups")
    if not isinstance(groups, list) or not groups:
        raise ConfigError("targets.json must contain a non-empty 'groups' list")

    validated_groups: list[dict[str, Any]] = []
    for g_idx, grp in enumerate(groups):
        if not isinstance(grp, dict):
            raise ConfigError(f"groups[{g_idx}] must be an object")
        gid = grp.get("id")
        if not isinstance(gid, str) or not gid.strip():
            raise ConfigError(f"groups[{g_idx}] missing id")
        eps = grp.get("endpoints", [])
        if not isinstance(eps, list):
            raise ConfigError(f"groups[{g_idx}].endpoints must be a list")
        v_eps: list[dict[str, Any]] = []
        for e_idx, ep in enumerate(eps):
            if not isinstance(ep, dict):
                raise ConfigError(f"groups[{g_idx}].endpoints[{e_idx}] must be an object")
            name = ep.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ConfigError(f"groups[{g_idx}].endpoints[{e_idx}] missing name")
            url = validate_https_url(ep.get("url"))
            codes = ep.get("expected_codes", [200])
            if not isinstance(codes, list) or not codes or not all(isinstance(c, int) and not isinstance(c, bool) and 100 <= c <= 599 for c in codes):
                raise ConfigError(f"groups[{g_idx}].endpoints[{e_idx}] invalid expected_codes")
            v_eps.append(
                {
                    "name": name.strip(),
                    "url": url,
                    "expected_codes": list(codes),
                    "critical": bool(ep.get("critical", True)),
                    "probe_enabled": bool(ep.get("probe_enabled", True)),
                }
            )

        renewals = grp.get("renewals", [])
        if not isinstance(renewals, list):
            raise ConfigError(f"groups[{g_idx}].renewals must be a list")
        v_ren: list[dict[str, str]] = []
        for r_idx, ren in enumerate(renewals):
            if not isinstance(ren, dict) or not isinstance(ren.get("asset"), str) or not isinstance(ren.get("expires_on"), str):
                raise ConfigError(f"groups[{g_idx}].renewals[{r_idx}] invalid")
            try:
                date.fromisoformat(ren["expires_on"])
            except ValueError as exc:
                raise ConfigError(f"groups[{g_idx}].renewals[{r_idx}] invalid expires_on") from exc
            v_ren.append({"asset": ren["asset"].strip(), "expires_on": ren["expires_on"]})

        validated_groups.append(
            {
                "id": gid.strip(),
                "display_name": str(grp.get("display_name") or gid).strip(),
                "endpoints": v_eps,
                "renewals": v_ren,
            }
        )
    return {"config_version": CONFIG_VERSION, "groups": validated_groups}


def default_https_probe(endpoint: dict[str, Any], timeout: float, now: datetime) -> dict[str, Any]:
    """Read-only HTTPS + TLS certificate expiry probe using stdlib only."""
    parsed = urllib.parse.urlsplit(endpoint["url"])
    host = parsed.hostname
    assert host is not None
    port = parsed.port or 443
    target = parsed.path or "/"
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    t0 = time.perf_counter()
    conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)
    try:
        conn.connect()
        peercert = conn.sock.getpeercert() if conn.sock is not None else None
        conn.request("GET", target, headers={"User-Agent": "ai-server-ops/1.0", "Connection": "close"})
        resp = conn.getresponse()
        try:
            code = int(resp.status)
        finally:
            resp.close()
        latency_ms = max(0, int(round((time.perf_counter() - t0) * 1000.0)))
        if not peercert or "notAfter" not in peercert:
            return {"ok": False, "http_code": code, "latency_ms": latency_ms, "tls_days_left": None, "tls_error": True, "error": "missing certificate expiry"}
        not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(peercert["notAfter"]), tz=timezone.utc)
        days_left = math.floor((not_after - now.astimezone(timezone.utc)).total_seconds() / 86400.0)
        return {"ok": True, "http_code": code, "latency_ms": latency_ms, "tls_days_left": int(days_left), "tls_error": False, "error": None}
    except (ssl.SSLCertVerificationError, ssl.SSLError) as exc:
        return {"ok": False, "http_code": None, "latency_ms": max(0, int(round((time.perf_counter() - t0) * 1000.0))), "tls_days_left": None, "tls_error": True, "error": scrub_sensitive(str(exc))}
    except (socket.timeout, TimeoutError, socket.gaierror, OSError, http.client.HTTPException) as exc:
        return {"ok": False, "http_code": None, "latency_ms": max(0, int(round((time.perf_counter() - t0) * 1000.0))), "tls_days_left": None, "tls_error": False, "error": scrub_sensitive(str(exc))}
    finally:
        conn.close()


def _tls_level(days: int) -> str:
    if days < 7:
        return "red"
    if days < 14:
        return "orange"
    if days < 30:
        return "yellow"
    return "green"


def evaluate_endpoint(endpoint: dict[str, Any], probe_result: dict[str, Any] | None) -> dict[str, Any]:
    if not endpoint.get("probe_enabled", True):
        return {
            "name": scrub_sensitive(endpoint["name"]),
            "url": scrub_sensitive(endpoint["url"]),
            "critical": endpoint["critical"],
            "status": "disabled",
            "level": "green",
            "http_code": None,
            "tls_days_left": None,
            "tls_error": False,
            "error": None,
        }
    assert probe_result is not None
    http_code = probe_result.get("http_code")
    tls_days = probe_result.get("tls_days_left")
    if tls_days is not None:
        tls_days = int(math.floor(float(tls_days)))
    tls_error = bool(probe_result.get("tls_error", False))
    err = scrub_sensitive(probe_result.get("error")) or None

    if tls_error or (tls_days is not None and tls_days < 0):
        return {
            "name": scrub_sensitive(endpoint["name"]),
            "url": scrub_sensitive(endpoint["url"]),
            "critical": endpoint["critical"],
            "status": "down",
            "level": "red",
            "http_code": http_code,
            "tls_days_left": tls_days,
            "tls_error": True,
            "error": err or "TLS verification failed",
        }
    if not probe_result.get("ok", False) or http_code not in endpoint["expected_codes"]:
        lv = "red" if endpoint["critical"] else "orange"
        if tls_days is not None:
            lv = max_level(lv, _tls_level(tls_days))
        return {
            "name": scrub_sensitive(endpoint["name"]),
            "url": scrub_sensitive(endpoint["url"]),
            "critical": endpoint["critical"],
            "status": "down",
            "level": lv,
            "http_code": http_code,
            "tls_days_left": tls_days,
            "tls_error": False,
            "error": err or (f"unexpected HTTP {http_code}" if http_code is not None else "unreachable"),
        }
    if tls_days is None:
        return {
            "name": scrub_sensitive(endpoint["name"]),
            "url": scrub_sensitive(endpoint["url"]),
            "critical": endpoint["critical"],
            "status": "down",
            "level": "red",
            "http_code": http_code,
            "tls_days_left": None,
            "tls_error": True,
            "error": "missing certificate days_left",
        }
    return {
        "name": scrub_sensitive(endpoint["name"]),
        "url": scrub_sensitive(endpoint["url"]),
        "critical": endpoint["critical"],
        "status": "ok",
        "level": _tls_level(tls_days),
        "http_code": int(http_code),
        "tls_days_left": tls_days,
        "tls_error": False,
        "error": None,
    }


def _parse_iso_dt(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load_watchdog_state(state_path: Path) -> dict[str, Any]:
    data = read_json_strict(state_path, allow_missing=True)
    if data is None:
        return {"schema_version": STATE_SCHEMA_VERSION, "updated_at": None, "active_alerts": {}, "disk_history": {}}
    active = data.get("active_alerts", {})
    hist = data.get("disk_history", {})
    if not isinstance(active, dict) or not isinstance(hist, dict):
        raise ConfigError("Corrupted watchdog state structure")
    return {"schema_version": STATE_SCHEMA_VERSION, "updated_at": data.get("updated_at"), "active_alerts": dict(active), "disk_history": dict(hist)}


def check_peer_summary(peer_path: Path, *, now: datetime, stale_after_minutes: float) -> dict[str, Any]:
    try:
        data = read_json_strict(peer_path, allow_missing=False)
    except ConfigError as exc:
        return {"checked": True, "status": "stale", "code": "peer_summary_stale", "level": "orange", "generated_at": None, "age_minutes": None, "error": scrub_sensitive(str(exc))}
    assert data is not None
    gen_dt = _parse_iso_dt(data.get("generated_at"))
    if gen_dt is None:
        return {"checked": True, "status": "stale", "code": "peer_summary_stale", "level": "orange", "generated_at": None, "age_minutes": None, "error": "missing valid generated_at"}
    age_sec = (now.astimezone(timezone.utc) - gen_dt).total_seconds()
    age_min = round(age_sec / 60.0, 2)
    if age_sec > stale_after_minutes * 60.0:
        return {"checked": True, "status": "stale", "code": "peer_summary_stale", "level": "orange", "generated_at": gen_dt.isoformat(timespec="seconds"), "age_minutes": age_min, "error": f"peer summary stale ({age_min}m > {stale_after_minutes}m)"}
    return {"checked": True, "status": "ok", "code": None, "level": "green", "generated_at": gen_dt.isoformat(timespec="seconds"), "age_minutes": age_min, "error": None}


def apply_alert_state_machine(
    *,
    scope_prefix: str,
    current_alerts: list[dict[str, Any]],
    prev_state: dict[str, Any],
    now: datetime,
    cooldown_minutes: float,
    flapped_count: int = 0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    now_utc = now.astimezone(timezone.utc)
    now_iso = now_utc.isoformat(timespec="seconds")
    prev_all = dict(prev_state.get("active_alerts", {}))
    prev_scoped = {k: v for k, v in prev_all.items() if k.startswith(scope_prefix)}
    other_scoped = {k: v for k, v in prev_all.items() if not k.startswith(scope_prefix)}
    cooldown_sec = float(cooldown_minutes) * 60.0

    new_alerts, escalated_alerts, renotified_alerts, suppressed_alerts = [], [], [], []
    next_scoped: dict[str, Any] = {}

    for alert in current_alerts:
        sig = f"{scope_prefix}{alert['signature']}"
        cur_level = alert["level"]
        prev_entry = prev_scoped.get(sig)
        if prev_entry is None:
            new_alerts.append(alert)
            next_scoped[sig] = {"signature": alert["signature"], "level": cur_level, "first_seen_at": now_iso, "last_seen_at": now_iso, "last_notified_at": now_iso, "last_notified_level": cur_level, "detail": alert["detail"]}
            continue

        prev_lv = prev_entry.get("last_notified_level", prev_entry.get("level", "orange"))
        last_dt = _parse_iso_dt(prev_entry.get("last_notified_at"))
        elapsed = (now_utc - last_dt).total_seconds() if last_dt else cooldown_sec + 1.0
        if LEVEL_RANK.get(cur_level, 0) > LEVEL_RANK.get(prev_lv, 0):
            escalated_alerts.append(alert)
            next_scoped[sig] = {"signature": alert["signature"], "level": cur_level, "first_seen_at": prev_entry.get("first_seen_at", now_iso), "last_seen_at": now_iso, "last_notified_at": now_iso, "last_notified_level": cur_level, "detail": alert["detail"]}
        elif elapsed >= cooldown_sec:
            renotified_alerts.append(alert)
            next_scoped[sig] = {"signature": alert["signature"], "level": cur_level, "first_seen_at": prev_entry.get("first_seen_at", now_iso), "last_seen_at": now_iso, "last_notified_at": now_iso, "last_notified_level": cur_level, "detail": alert["detail"]}
        else:
            suppressed_alerts.append(alert)
            next_scoped[sig] = {"signature": alert["signature"], "level": cur_level, "first_seen_at": prev_entry.get("first_seen_at", now_iso), "last_seen_at": now_iso, "last_notified_at": prev_entry.get("last_notified_at", now_iso), "last_notified_level": prev_lv, "detail": alert["detail"]}

    resolved_alerts = [
        {"signature": e.get("signature", k[len(scope_prefix) :]), "previous_level": e.get("level", "orange")}
        for k, e in prev_scoped.items()
        if k not in next_scoped
    ]
    recovered_all = bool(prev_scoped) and not next_scoped
    if escalated_alerts:
        event_type, should_wake = "escalated", True
    elif new_alerts or renotified_alerts:
        event_type, should_wake = "alert", True
    elif recovered_all:
        event_type, should_wake = "recovered", True
    elif suppressed_alerts:
        event_type, should_wake = "cooldown", False
    elif flapped_count > 0:
        event_type, should_wake = "flapped", False
    else:
        event_type, should_wake = "ok", False

    merged = dict(other_scoped)
    merged.update(next_scoped)
    next_state = {"schema_version": STATE_SCHEMA_VERSION, "updated_at": now_iso, "active_alerts": merged, "disk_history": dict(prev_state.get("disk_history", {}))}
    decision = {
        "event_type": event_type,
        "should_wake": should_wake,
        "new_alerts": new_alerts,
        "escalated_alerts": escalated_alerts,
        "renotified_alerts": renotified_alerts,
        "suppressed_alerts": suppressed_alerts,
        "resolved_alerts": resolved_alerts,
        "active_count": len(next_scoped),
    }
    return decision, next_state


def _build_external_plain_summary(
    *,
    decision: dict[str, Any],
    flapped_count: int,
    peer_check: dict[str, Any] | None,
) -> str:
    ev = decision["event_type"]
    active = decision["active_count"]
    if ev == "recovered":
        resolved = len(decision["resolved_alerts"])
        return sanitize_plain_chinese(f"外网监控已全面恢复正常，此前{resolved}项异常已全部消除。")
    if ev in ("alert", "escalated"):
        triggered = decision["escalated_alerts"] + decision["new_alerts"] + decision["renotified_alerts"]
        red_cnt = sum(1 for a in triggered if a["level"] == "red")
        orange_cnt = sum(1 for a in triggered if a["level"] == "orange")
        parts: list[str] = ["外网告警等级升级" if ev == "escalated" else "外网哨兵确认异常"]
        if red_cnt:
            parts.append(f"高危异常{red_cnt}项")
        if orange_cnt:
            parts.append(f"中危异常{orange_cnt}项")
        if peer_check and peer_check.get("status") == "stale":
            parts.append("对端巡检摘要已超期未更新")
        parts.append("请运维及时排查")
        return sanitize_plain_chinese("，".join(parts) + "。")
    if ev == "cooldown":
        return sanitize_plain_chinese(f"外网存在{active}项已知异常，仍在冷却静默期内，暂不重复提醒。")
    if ev == "flapped":
        return sanitize_plain_chinese(f"外网巡检正常，有{flapped_count}个站点出现瞬时抖动并在复测后恢复，未触发告警。")
    return sanitize_plain_chinese("外网哨兵巡检正常，全部监控站点与到期项均无高危异常。")


def _build_internal_plain_summary(
    *,
    decision: dict[str, Any],
    mem_pct: float,
    disk_pct: float,
    disk_eta_days: float | None,
    abnormal_services: list[dict[str, Any]],
) -> str:
    ev = decision["event_type"]
    if ev == "recovered":
        return sanitize_plain_chinese(
            f"主机内部体检已全面恢复正常，当前内存占用约{int(round(mem_pct))}%，根盘占用约{int(round(disk_pct))}%。"
        )
    parts: list[str] = [f"主机内部体检完成，内存占用{int(round(mem_pct))}%，根盘占用{int(round(disk_pct))}%"]
    if disk_eta_days is not None:
        parts.append(f"预计磁盘约{int(round(disk_eta_days))}天后耗尽")
    if abnormal_services:
        parts.append(f"发现{len(abnormal_services)}个异常或反复重启服务")
    if ev in ("alert", "escalated"):
        parts.append("请运维及时排查")
    elif ev == "cooldown":
        parts.append("已知异常仍在冷却静默期内")
    else:
        parts.append("整体运行平稳")
    return sanitize_plain_chinese("，".join(parts) + "。")


def run_external_mode(
    *,
    targets_file: Path,
    state_file: Path,
    summary_out: Path | None = None,
    peer_summary: Path | None = None,
    retry_delay: float = DEFAULT_RETRY_DELAY,
    cooldown_minutes: float = DEFAULT_COOLDOWN_MINUTES,
    stale_after_minutes: float = DEFAULT_STALE_AFTER_MINUTES,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    read_only: bool = False,
    now: datetime | None = None,
    probe_fn: Callable[[dict[str, Any], float, datetime], dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    if not _is_finite_number(retry_delay) or not (0.0 <= float(retry_delay) <= 300.0):
        raise ConfigError("--retry-delay must be in 0..300")
    if not _is_finite_number(cooldown_minutes) or float(cooldown_minutes) < 0:
        raise ConfigError("--cooldown-minutes must be >= 0")
    if not _is_finite_number(stale_after_minutes) or float(stale_after_minutes) <= 0:
        raise ConfigError("--stale-after-minutes must be > 0")

    run_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    cfg = load_targets_config(targets_file)
    prev_state = load_watchdog_state(state_file)
    eff_probe = probe_fn or default_https_probe

    jobs: list[tuple[int, int, dict[str, Any]]] = []
    for g_idx, grp in enumerate(cfg["groups"]):
        for e_idx, ep in enumerate(grp["endpoints"]):
            if ep["probe_enabled"]:
                jobs.append((g_idx, e_idx, ep))

    raw_results: dict[tuple[int, int], dict[str, Any]] = {}
    if jobs:
        with ThreadPoolExecutor(max_workers=min(MAX_PROBE_WORKERS, len(jobs))) as pool:
            futs = {(g_i, e_i): pool.submit(eff_probe, ep, float(timeout), run_now) for g_i, e_i, ep in jobs}
            for key, fut in futs.items():
                try:
                    raw_results[key] = fut.result()
                except Exception as exc:
                    raw_results[key] = {"ok": False, "http_code": None, "latency_ms": None, "tls_days_left": None, "tls_error": False, "error": scrub_sensitive(str(exc))}

    groups_out: list[dict[str, Any]] = []
    failing: list[tuple[int, int, dict[str, Any]]] = []
    for g_idx, grp in enumerate(cfg["groups"]):
        ep_results = []
        for e_idx, ep in enumerate(grp["endpoints"]):
            ev = evaluate_endpoint(ep, raw_results.get((g_idx, e_idx)))
            if ev["status"] == "down":
                failing.append((g_idx, e_idx, ep))
            ep_results.append(ev)
        ren_results = []
        for ren in grp["renewals"]:
            days_left = (date.fromisoformat(ren["expires_on"]) - run_now.date()).days
            rlv = "red" if days_left < 7 else ("orange" if days_left < 15 else ("yellow" if days_left <= 30 else "green"))
            ren_results.append({"asset": scrub_sensitive(ren["asset"]), "expires_on": ren["expires_on"], "days_left": days_left, "level": rlv})
        groups_out.append({"id": grp["id"], "display_name": scrub_sensitive(grp["display_name"]), "endpoints": ep_results, "renewals": ren_results, "level": "green"})

    flapped: list[dict[str, Any]] = []
    confirmed_down: list[dict[str, Any]] = []
    if failing:
        if float(retry_delay) > 0:
            sleep_fn(float(retry_delay))
        retry_now = run_now + timedelta(seconds=float(retry_delay))
        for g_idx, e_idx, ep in failing:
            init_ep = groups_out[g_idx]["endpoints"][e_idx]
            try:
                sec_raw = eff_probe(ep, float(timeout), retry_now)
            except Exception as exc:
                sec_raw = {"ok": False, "http_code": None, "latency_ms": None, "tls_days_left": None, "tls_error": False, "error": scrub_sensitive(str(exc))}
            sec_ev = evaluate_endpoint(ep, sec_raw)
            if sec_ev["status"] == "ok":
                sec_ev["flapped"] = True
                sec_ev["debounce_status"] = "flapped"
                sec_ev["initial_error"] = init_ep.get("error")
                groups_out[g_idx]["endpoints"][e_idx] = sec_ev
                flapped.append({"group": groups_out[g_idx]["id"], "name": sec_ev["name"]})
            else:
                sec_ev["flapped"] = False
                sec_ev["debounce_status"] = "confirmed_down"
                groups_out[g_idx]["endpoints"][e_idx] = sec_ev
                confirmed_down.append({"group": groups_out[g_idx]["id"], "name": sec_ev["name"], "level": sec_ev["level"]})

    current_alerts: list[dict[str, Any]] = []
    all_levels: list[str] = []
    for grp in groups_out:
        glvs = [ep["level"] for ep in grp["endpoints"]] + [r["level"] for r in grp["renewals"]]
        grp["level"] = max_level(*glvs) if glvs else "green"
        all_levels.append(grp["level"])
        for ep in grp["endpoints"]:
            if ep["level"] in ("orange", "red"):
                current_alerts.append({"signature": f"endpoint:{grp['id']}:{ep['name']}", "level": ep["level"], "detail": scrub_sensitive(ep.get("error") or ep["status"])})
        for r in grp["renewals"]:
            if r["level"] in ("orange", "red"):
                current_alerts.append({"signature": f"renewal:{grp['id']}:{r['asset']}", "level": r["level"], "detail": f"{r['days_left']} days left"})

    peer_check: dict[str, Any] | None = None
    if peer_summary is not None:
        peer_check = check_peer_summary(peer_summary, now=run_now, stale_after_minutes=float(stale_after_minutes))
        all_levels.append(peer_check["level"])
        if peer_check["level"] in ("orange", "red"):
            current_alerts.append({"signature": "peer:peer_summary_stale", "level": peer_check["level"], "detail": peer_check.get("error") or "peer summary stale"})

    decision, next_state = apply_alert_state_machine(
        scope_prefix="external:",
        current_alerts=current_alerts,
        prev_state=prev_state,
        now=run_now,
        cooldown_minutes=float(cooldown_minutes),
        flapped_count=len(flapped),
    )

    overall_level = max_level(*all_levels) if all_levels else "green"
    plain_summary = _build_external_plain_summary(
        decision=decision,
        flapped_count=len(flapped),
        peer_check=peer_check,
    )
    result = {
        "schema_version": SCHEMA_VERSION,
        "mode": "external",
        "generated_at": run_now.isoformat(timespec="seconds"),
        "read_only": bool(read_only),
        "overall_level": overall_level,
        "event_type": decision["event_type"],
        "should_wake": decision["should_wake"],
        "plain_summary": plain_summary,
        "flapped_endpoints": flapped,
        "confirmed_down_endpoints": confirmed_down,
        "peer_check": peer_check,
        "decision": decision,
        "groups": groups_out,
    }
    if not read_only:
        atomic_write_json(state_file, next_state)
        if summary_out is not None:
            atomic_write_json(summary_out, result)
    return result


def validate_ssh_host_alias(alias: str) -> str:
    if not isinstance(alias, str) or not SSH_HOST_ALIAS_RE.match(alias):
        raise ConfigError("Invalid SSH host alias")
    if _IPV4_RE.fullmatch(alias):
        raise ConfigError("Use an SSH config host alias instead of a raw IP address")
    return alias


def build_internal_readonly_command(log_dirs: list[str]) -> str:
    for d in log_dirs:
        if not SAFE_LOG_DIR_RE.match(d) or ".." in d.split("/"):
            raise ConfigError(f"Unsafe log directory: {scrub_sensitive(d)}")
    joined = " ".join(log_dirs)
    return (
        "printf '===FREE===\\n'; free -b; "
        "printf '===DF===\\n'; df -B1 -P /; "
        "printf '===SYSTEMD===\\n'; "
        "systemctl list-units --type=service --state=failed,activating --no-pager --no-legend --plain 2>/dev/null || true; "
        f"printf '===DU===\\n'; du -sb {joined} 2>/dev/null || true"
    )


def default_ssh_runner(ssh_host: str, command: str, timeout: float) -> tuple[int, str, str]:
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={max(3, int(timeout))}", "-o", "StrictHostKeyChecking=yes", "--", ssh_host, command],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=float(timeout),
        check=False,
        creationflags=CREATE_NO_WINDOW,
    )
    return proc.returncode, proc.stdout, proc.stderr


def update_and_estimate_disk_eta(
    history: list[dict[str, Any]],
    *,
    now: datetime,
    used_bytes: int,
    total_bytes: int,
    avail_bytes: int,
) -> tuple[list[dict[str, Any]], float | None]:
    now_utc = now.astimezone(timezone.utc)
    cutoff = now_utc - timedelta(days=DISK_HISTORY_RETENTION_DAYS)
    cleaned: list[tuple[datetime, int, int]] = []
    for s in history:
        if not isinstance(s, dict):
            continue
        ts = _parse_iso_dt(s.get("ts"))
        u, t = s.get("used_bytes"), s.get("total_bytes")
        if ts and isinstance(u, int) and not isinstance(u, bool) and isinstance(t, int) and not isinstance(t, bool) and ts >= cutoff:
            cleaned.append((ts, u, t))
    cleaned.append((now_utc, int(used_bytes), int(total_bytes)))
    cleaned.sort(key=lambda x: x[0])
    deduped: list[tuple[datetime, int, int]] = []
    for item in cleaned:
        if deduped and deduped[-1][0] == item[0]:
            deduped[-1] = item
        else:
            deduped.append(item)
    new_hist = [{"ts": dt.isoformat(timespec="seconds"), "used_bytes": u, "total_bytes": t} for dt, u, t in deduped]

    if len(deduped) < 2:
        return new_hist, None
    t0 = deduped[0][0]
    span = (deduped[-1][0] - t0).total_seconds()
    net_growth = deduped[-1][1] - deduped[0][1]
    if span < DISK_ETA_MIN_SPAN_SECONDS or net_growth <= 0:
        return new_hist, None

    xs = [(dt - t0).total_seconds() / 86400.0 for dt, _, _ in deduped]
    ys = [float(u) for _, u, _ in deduped]
    xm, ym = sum(xs) / len(xs), sum(ys) / len(ys)
    denom = sum((x - xm) ** 2 for x in xs)
    if denom <= 0:
        return new_hist, None
    slope = sum((x - xm) * (y - ym) for x, y in zip(xs, ys)) / denom
    if slope <= 0:
        return new_hist, None
    return new_hist, round(max(0.0, float(avail_bytes)) / slope, 1)


def run_internal_mode(
    *,
    ssh_host: str,
    state_file: Path,
    core_services: list[str] | None = None,
    log_dirs: list[str] | None = None,
    cooldown_minutes: float = DEFAULT_COOLDOWN_MINUTES,
    ssh_timeout: float = DEFAULT_SSH_TIMEOUT,
    read_only: bool = False,
    now: datetime | None = None,
    ssh_runner: Callable[[str, str, float], tuple[int, str, str]] = default_ssh_runner,
) -> dict[str, Any]:
    alias = validate_ssh_host_alias(ssh_host)
    run_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    prev_state = load_watchdog_state(state_file)
    core_set = set()
    for svc in core_services or []:
        if not SAFE_SERVICE_RE.match(svc):
            raise ConfigError(f"Invalid service name: {scrub_sensitive(svc)}")
        core_set.add(svc if svc.endswith(".service") else f"{svc}.service")

    cmd = build_internal_readonly_command(log_dirs or list(DEFAULT_INTERNAL_LOG_DIRS))
    rc, stdout, stderr = ssh_runner(alias, cmd, float(ssh_timeout))
    if rc != 0:
        err = scrub_sensitive(stderr.strip() or f"ssh exit {rc}")
        decision, next_state = apply_alert_state_machine(
            scope_prefix=f"internal:{alias}:",
            current_alerts=[{"signature": f"ssh_unreachable:{alias}", "level": "red", "detail": err}],
            prev_state=prev_state,
            now=run_now,
            cooldown_minutes=float(cooldown_minutes),
        )
        if not read_only:
            atomic_write_json(state_file, next_state)
        return {
            "schema_version": SCHEMA_VERSION,
            "mode": "internal",
            "ssh_host": alias,
            "generated_at": run_now.isoformat(timespec="seconds"),
            "read_only": bool(read_only),
            "overall_level": "red",
            "event_type": decision["event_type"],
            "should_wake": decision["should_wake"],
            "plain_summary": sanitize_plain_chinese("主机内部只读连接失败，请运维排查连通性。"),
            "error": err,
            "decision": decision,
        }

    sections: dict[str, list[str]] = {"FREE": [], "DF": [], "SYSTEMD": [], "DU": []}
    cur: str | None = None
    for line in stdout.splitlines():
        s = line.strip()
        if s.startswith("===") and s.endswith("===") and s[3:-3].strip() in sections:
            cur = s[3:-3].strip()
        elif cur and s:
            sections[cur].append(s)

    mem: dict[str, Any] = {}
    swap: dict[str, Any] = {"total_bytes": 0, "used_bytes": 0, "used_pct": 0.0}
    for line in sections["FREE"]:
        p = line.split()
        if not p:
            continue
        lbl = p[0].rstrip(":").lower()
        if lbl == "mem" and len(p) >= 3:
            tot, used = int(p[1]), int(p[2])
            avail = int(p[6]) if len(p) >= 7 else max(0, tot - used)
            mem = {"total_bytes": tot, "used_bytes": used, "available_bytes": avail, "used_pct": round(((tot - avail) / tot) * 100.0, 2) if tot > 0 else 0.0}
        elif lbl == "swap" and len(p) >= 3:
            tot, used = int(p[1]), int(p[2])
            swap = {"total_bytes": tot, "used_bytes": used, "used_pct": round((used / tot) * 100.0, 2) if tot > 0 else 0.0}
    if not mem:
        raise ValueError("Failed to parse memory metrics")

    disk: dict[str, Any] = {}
    for line in sections["DF"]:
        p = line.split()
        if len(p) >= 6 and p[5] == "/":
            tot, used, avail = int(p[1]), int(p[2]), int(p[3])
            disk = {"mount": "/", "total_bytes": tot, "used_bytes": used, "avail_bytes": avail, "used_pct": round((used / tot) * 100.0, 2) if tot > 0 else 0.0}
            break
    if not disk:
        raise ValueError("Failed to parse root disk metrics")

    abnormal_services: list[dict[str, Any]] = []
    for line in sections["SYSTEMD"]:
        p = line.split(None, 4)
        if len(p) < 4 or not p[0].endswith(".service"):
            continue
        unit, active, sub = p[0], p[2], p[3]
        is_failed = active == "failed" or sub == "failed"
        is_restarting = sub == "auto-restart" or (active == "activating" and "auto-restart" in line)
        if is_failed or is_restarting:
            abnormal_services.append({"unit": scrub_sensitive(unit), "active": active, "sub": sub, "kind": "failed" if is_failed else "auto_restart", "level": "red" if unit in core_set else "orange"})

    large_dirs: list[dict[str, Any]] = []
    for line in sections["DU"]:
        p = line.split(None, 1)
        if len(p) == 2 and p[0].isdigit():
            large_dirs.append({"dir": scrub_sensitive(p[1].strip()), "bytes": int(p[0])})
    large_dirs.sort(key=lambda x: x["bytes"], reverse=True)

    raw_hist = prev_state.get("disk_history", {}).get(alias, [])
    new_hist, eta_days = update_and_estimate_disk_eta(raw_hist if isinstance(raw_hist, list) else [], now=run_now, used_bytes=disk["used_bytes"], total_bytes=disk["total_bytes"], avail_bytes=disk["avail_bytes"])
    disk["disk_eta_days"] = eta_days

    mem_lv = "red" if mem["used_pct"] >= 92 else ("orange" if mem["used_pct"] >= 85 else ("yellow" if mem["used_pct"] >= 75 else "green"))
    swap_lv = "orange" if swap["total_bytes"] > 0 and swap["used_pct"] >= 80 else ("yellow" if swap["total_bytes"] > 0 and swap["used_pct"] >= 50 else "green")
    disk_lv = "red" if disk["used_pct"] >= 90 else ("orange" if disk["used_pct"] >= 80 else ("yellow" if disk["used_pct"] >= 70 else "green"))
    eta_lv = "green" if eta_days is None else ("red" if eta_days < 7 else ("orange" if eta_days < 14 else ("yellow" if eta_days < 30 else "green")))

    current_alerts: list[dict[str, Any]] = []
    if mem_lv in ("orange", "red"):
        current_alerts.append({"signature": f"memory:{alias}", "level": mem_lv, "detail": f"memory {mem['used_pct']}%"})
    if swap_lv in ("orange", "red"):
        current_alerts.append({"signature": f"swap:{alias}", "level": swap_lv, "detail": f"swap {swap['used_pct']}%"})
    comb_disk_lv = max_level(disk_lv, eta_lv)
    if comb_disk_lv in ("orange", "red"):
        current_alerts.append({"signature": f"disk:{alias}:/", "level": comb_disk_lv, "detail": f"disk {disk['used_pct']}% eta={eta_days}"})
    for svc in abnormal_services:
        current_alerts.append({"signature": f"service:{alias}:{svc['unit']}", "level": svc["level"], "detail": f"{svc['active']}/{svc['sub']}"})

    decision, next_state = apply_alert_state_machine(scope_prefix=f"internal:{alias}:", current_alerts=current_alerts, prev_state=prev_state, now=run_now, cooldown_minutes=float(cooldown_minutes))
    next_state["disk_history"][alias] = new_hist
    if not read_only:
        atomic_write_json(state_file, next_state)

    overall_level = max_level(mem_lv, swap_lv, disk_lv, eta_lv, *(s["level"] for s in abnormal_services))
    plain_summary = _build_internal_plain_summary(
        decision=decision,
        mem_pct=float(mem["used_pct"]),
        disk_pct=float(disk["used_pct"]),
        disk_eta_days=eta_days,
        abnormal_services=abnormal_services,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "internal",
        "ssh_host": alias,
        "generated_at": run_now.isoformat(timespec="seconds"),
        "read_only": bool(read_only),
        "overall_level": overall_level,
        "event_type": decision["event_type"],
        "should_wake": decision["should_wake"],
        "plain_summary": plain_summary,
        "memory": mem,
        "swap": swap,
        "disk": disk,
        "abnormal_services": abnormal_services,
        "large_dirs": large_dirs,
        "decision": decision,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cloud_watchdog.py", description="Zero-dependency 0-Token debounced watchdog & zero-sudo internal inspector.")
    p.add_argument("--mode", choices=("external", "internal"), default="external")
    p.add_argument("--targets", type=Path, default=Path("targets.json"), help="Targets JSON file for external mode")
    p.add_argument("--state-file", type=Path, default=Path("watchdog-state.json"), help="Alert state & disk history JSON")
    p.add_argument("--summary-out", type=Path, default=None, help="Optional summary output JSON")
    p.add_argument("--peer-summary", type=Path, default=None, help="Optional peer summary JSON (dead-man switch)")
    p.add_argument("--retry-delay", type=float, default=DEFAULT_RETRY_DELAY)
    p.add_argument("--cooldown-minutes", type=float, default=DEFAULT_COOLDOWN_MINUTES)
    p.add_argument("--stale-after-minutes", type=float, default=DEFAULT_STALE_AFTER_MINUTES)
    p.add_argument("--timeout", type=float, default=DEFAULT_HTTP_TIMEOUT)
    p.add_argument("--ssh-host", type=str, default=None)
    p.add_argument("--ssh-timeout", type=float, default=DEFAULT_SSH_TIMEOUT)
    p.add_argument("--core-service", action="append", default=[])
    p.add_argument("--log-dir", action="append", default=[])
    p.add_argument("--precheck", action="store_true", help="Exit 0 on actionable event, 1 on silent, 2 on error")
    p.add_argument("--read-only", action="store_true", help="Strictly zero disk writes")
    p.add_argument("--json", action="store_true")
    return p


def main(
    argv: list[str] | None = None,
    *,
    now: datetime | None = None,
    probe_fn: Callable[[dict[str, Any], float, datetime], dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    ssh_runner: Callable[[str, str, float], tuple[int, str, str]] = default_ssh_runner,
) -> int:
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

    try:
        if args.mode == "external":
            res = run_external_mode(
                targets_file=args.targets,
                state_file=args.state_file,
                summary_out=args.summary_out,
                peer_summary=args.peer_summary,
                retry_delay=args.retry_delay,
                cooldown_minutes=args.cooldown_minutes,
                stale_after_minutes=args.stale_after_minutes,
                timeout=args.timeout,
                read_only=bool(args.read_only),
                now=now,
                probe_fn=probe_fn,
                sleep_fn=sleep_fn,
            )
        else:
            if not args.ssh_host:
                raise ConfigError("--ssh-host is required in internal mode")
            res = run_internal_mode(
                ssh_host=args.ssh_host,
                state_file=args.state_file,
                core_services=args.core_service,
                log_dirs=args.log_dir or None,
                cooldown_minutes=args.cooldown_minutes,
                ssh_timeout=args.ssh_timeout,
                read_only=bool(args.read_only),
                now=now,
                ssh_runner=ssh_runner,
            )
    except (ConfigError, Exception) as exc:
        print(f"error: {scrub_sensitive(str(exc))}", file=sys.stderr)
        return 2

    if args.precheck:
        if res["should_wake"]:
            compact = {
                "schema_version": res["schema_version"],
                "mode": res["mode"],
                "generated_at": res["generated_at"],
                "overall_level": res["overall_level"],
                "event_type": res["event_type"],
                "should_wake": True,
                "plain_summary": res["plain_summary"],
                "active_count": res["decision"]["active_count"],
                "new_count": len(res["decision"]["new_alerts"]),
                "escalated_count": len(res["decision"]["escalated_alerts"]),
                "resolved_count": len(res["decision"]["resolved_alerts"]),
            }
            print(json.dumps(compact, ensure_ascii=False, separators=(",", ":")))
            return 0
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        return 1

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
