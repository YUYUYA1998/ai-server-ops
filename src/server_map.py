#!/usr/bin/env python3
"""One-Page Server Map read-only collector and declarative expected.json drift detector (Python 3.12 stdlib)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable

SCHEMA_VERSION = "1.0"
EXPECTED_VERSION = "1.0"
DEFAULT_SSH_TIMEOUT = 15.0
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

SSH_HOST_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_POSIX_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,200}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SS_PROC_RE = re.compile(r'\("([^"\\]{1,64})"')
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")

# Unified full sensitive scrubbers (aligned with cloud_watchdog.py)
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
    """Invalid arguments, schema, or file path."""


def scrub_sensitive(text: str | None) -> str:
    """Scrub private keys, cloud keys, CLI credentials, emails, user paths, IPv4, full & compressed IPv6, phones, and IDs."""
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


def _scrub_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return scrub_sensitive(obj)
    if isinstance(obj, list):
        return [_scrub_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {scrub_sensitive(str(k)): _scrub_obj(v) for k, v in obj.items()}
    return obj


def _reject_non_finite_json(val: str) -> Any:
    raise ConfigError(f"Non-finite JSON constant rejected: {val}")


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


def read_json_strict(path: Path) -> dict[str, Any]:
    checked = ensure_no_reparse_in_chain(path)
    if not os.path.lexists(str(checked)):
        raise ConfigError(f"File not found: {checked.name}")
    st = os.lstat(str(checked))
    if _is_reparse_or_symlink_stat(st) or not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"Not a regular file: {checked.name}")
    raw = checked.read_bytes()
    if raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        raise ConfigError(f"UTF BOM rejected: {checked.name}")
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_non_finite_json)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Invalid JSON in {checked.name}") from exc
    if not isinstance(data, dict):
        raise ConfigError("JSON root must be an object")
    return data


def atomic_write_text(out_path: Path, text: str) -> None:
    abs_out = ensure_no_reparse_in_chain(out_path)
    if os.path.lexists(str(abs_out)):
        st = os.lstat(str(abs_out))
        if _is_reparse_or_symlink_stat(st) or stat.S_ISDIR(st.st_mode):
            raise ConfigError("Refusing to write to symlink or directory")
    abs_out.parent.mkdir(parents=True, exist_ok=True)
    ensure_no_reparse_in_chain(abs_out.parent)

    encoded = text.encode("utf-8")
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(abs_out.parent),
            prefix=".server-map-",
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


def validate_ssh_host_alias(alias: str) -> str:
    if not isinstance(alias, str) or not SSH_HOST_ALIAS_RE.match(alias):
        raise ConfigError("Invalid SSH host alias")
    if _IPV4_RE.fullmatch(alias):
        raise ConfigError("Use an SSH host alias instead of a raw IP address")
    return alias


def build_collect_readonly_command(config_files: list[str]) -> str:
    for p in config_files:
        if not SAFE_POSIX_PATH_RE.match(p) or ".." in p.split("/"):
            raise ConfigError(f"Invalid config file path: {scrub_sensitive(p)}")
    hash_cmd = f"sha256sum {' '.join(config_files)} 2>/dev/null || true" if config_files else "true"
    return (
        "printf '===SERVICES===\\n'; "
        "systemctl list-units --type=service --all --no-pager --no-legend --plain 2>/dev/null || true; "
        "printf '===PORTS===\\n'; "
        "(ss -lntupH 2>/dev/null || ss -lntH 2>/dev/null || true); "
        "printf '===DOMAINS===\\n'; "
        "grep -hE '^[[:space:]]*(server_name|proxy_pass)[[:space:]]+' "
        "/etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf 2>/dev/null || true; "
        f"printf '===HASHES===\\n'; {hash_cmd}"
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


def classify_bind_scope(raw_addr: str) -> str:
    """Map socket bind address to loopback / private / public without storing raw IPs."""
    addr = raw_addr.strip().strip("[]")
    if "%" in addr:
        addr = addr.split("%", 1)[0]
    if addr in ("*", "::", ""):
        return "public"
    try:
        ip_obj = ipaddress.ip_address(addr)
    except ValueError:
        return "public"
    if ip_obj.is_unspecified:
        return "public"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_private or ip_obj.is_link_local:
        return "private"
    return "public"


def _split_host_port(token: str) -> tuple[str, int] | None:
    if ":" not in token:
        return None
    if token.startswith("["):
        idx = token.rfind("]:")
        if idx < 0:
            return None
        host, port_s = token[1:idx], token[idx + 2 :]
    else:
        host, port_s = token.rsplit(":", 1)
    if not port_s.isdigit():
        return None
    port = int(port_s)
    return (host, port) if 1 <= port <= 65535 else None


def parse_collected_sections(raw_output: str) -> dict[str, Any]:
    sections: dict[str, list[str]] = {"SERVICES": [], "PORTS": [], "DOMAINS": [], "HASHES": []}
    cur: str | None = None
    for line in raw_output.splitlines():
        s = line.strip()
        if s.startswith("===") and s.endswith("===") and s[3:-3].strip() in sections:
            cur = s[3:-3].strip()
        elif cur and s:
            sections[cur].append(s)

    services: list[dict[str, str]] = []
    seen_s: set[str] = set()
    for line in sections["SERVICES"]:
        p = line.split(None, 4)
        if len(p) >= 4 and p[0].endswith(".service") and p[0] not in seen_s:
            seen_s.add(p[0])
            services.append({"unit": scrub_sensitive(p[0]), "load": scrub_sensitive(p[1]), "active": scrub_sensitive(p[2]), "sub": scrub_sensitive(p[3])})
    services.sort(key=lambda x: x["unit"])

    ports: list[dict[str, Any]] = []
    seen_p: set[tuple[str, int, str, str]] = set()
    for line in sections["PORTS"]:
        p = line.split()
        if len(p) < 5:
            continue
        proto_raw = p[0].lower()
        proto = "tcp" if proto_raw.startswith("tcp") else ("udp" if proto_raw.startswith("udp") else "")
        if not proto:
            continue
        local_tok = p[4] if p[1].upper() in ("LISTEN", "UNCONN") else p[3]
        hp = _split_host_port(local_tok)
        if hp is None:
            continue
        scope = classify_bind_scope(hp[0])
        m = SS_PROC_RE.search(line)
        proc = scrub_sensitive(m.group(1)) if m else "unknown"
        key = (proto, hp[1], scope, proc)
        if key not in seen_p:
            seen_p.add(key)
            ports.append({"proto": proto, "port": hp[1], "bind_scope": scope, "process": proc})
    ports.sort(key=lambda x: (x["port"], x["proto"], x["bind_scope"], x["process"]))

    domains: list[dict[str, Any]] = []
    cur_doms: list[str] = []
    for raw_line in sections["DOMAINS"]:
        line = raw_line.strip().rstrip(";").strip()
        p = line.split()
        if len(p) < 2:
            continue
        if p[0].lower() == "server_name":
            cur_doms = [t.strip(";").lower() for t in p[1:] if "." in t and not _IPV4_RE.fullmatch(t.strip(";")) and DOMAIN_RE.match(t.strip(";").lower())]
        elif p[0].lower() == "proxy_pass" and cur_doms:
            pm = re.search(r":(\d{2,5})(?:/|$)", p[1].strip(";"))
            uport = int(pm.group(1)) if pm else None
            for d in cur_doms:
                domains.append({"domain": d, "upstream_port": uport})
            cur_doms = []
    dedup_doms = list({(d["domain"], d["upstream_port"]): d for d in domains}.values())
    dedup_doms.sort(key=lambda x: (x["domain"], x["upstream_port"] or 0))

    hashes: dict[str, str] = {}
    for line in sections["HASHES"]:
        p = line.split(None, 1)
        if len(p) == 2:
            dig, fpath = p[0].strip().lower(), p[1].strip().lstrip("*")
            if SHA256_HEX_RE.match(dig) and SAFE_POSIX_PATH_RE.match(fpath):
                hashes[fpath] = dig

    return {"services": services, "ports": ports, "domains": dedup_doms, "config_hashes": dict(sorted(hashes.items()))}


def render_one_page_markdown(actual: dict[str, Any]) -> str:
    host = scrub_sensitive(str(actual["host_alias"]))
    svcs = actual["services"]
    ports = actual["ports"]
    doms = actual["domains"]
    hashes = actual["config_hashes"]
    active_svcs = [s for s in svcs if s["active"] == "active"]
    bad_svcs = [s for s in svcs if s["active"] == "failed" or s["sub"] == "auto-restart"]
    pub_ports = [p for p in ports if p["bind_scope"] == "public"]

    lines = [
        f"# One-Page Server Map ({host})",
        "",
        f"- Collected at: `{actual['generated_at']}`",
        f"- Active services: `{len(active_svcs)}` | Abnormal/restarting services: `{len(bad_svcs)}`",
        f"- Listening ports: `{len(ports)}` (public: `{len(pub_ports)}`)",
        "- Privacy guarantee: bind scope + short process name + config SHA-256 only; zero raw IPs, command-line flags, or secrets.",
        "",
        "## 1. Listening Ports",
        "",
        "| Proto | Port | Bind Scope | Process |",
        "| --- | ---: | --- | --- |",
    ]
    for p in ports:
        lines.append(f"| {p['proto']} | {p['port']} | {p['bind_scope']} | {scrub_sensitive(str(p['process']))} |")
    if not ports:
        lines.append("| - | - | none | - |")

    lines.extend(["", "## 2. Public Domain Routes", "", "| Domain | Upstream Port |", "| --- | ---: |"])
    for d in doms:
        lines.append(f"| {scrub_sensitive(str(d['domain']))} | {d['upstream_port'] if d['upstream_port'] is not None else 'static'} |")
    if not doms:
        lines.append("| none | - |")

    lines.extend(["", "## 3. Systemd Services", "", "| Unit | Active | Sub |", "| --- | --- | --- |"])
    for s in bad_svcs + [x for x in active_svcs if x not in bad_svcs]:
        lines.append(f"| {scrub_sensitive(str(s['unit']))} | {scrub_sensitive(str(s['active']))} | {scrub_sensitive(str(s['sub']))} |")

    lines.extend(["", "## 4. Critical Config SHA-256 Fingerprints", "", "| Path | SHA-256 (prefix) |", "| --- | --- |"])
    for k, v in hashes.items():
        lines.append(f"| {scrub_sensitive(str(k))} | `{v[:16]}` |")
    if not hashes:
        lines.append("| none | - |")
    lines.append("")
    return scrub_sensitive("\n".join(lines))


def collect_server_map(
    *,
    ssh_host: str,
    out_actual: Path,
    out_md: Path,
    config_files: list[str] | None = None,
    ssh_timeout: float = DEFAULT_SSH_TIMEOUT,
    now: datetime | None = None,
    ssh_runner: Callable[[str, str, float], tuple[int, str, str]] = default_ssh_runner,
    collector_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    alias = validate_ssh_host_alias(ssh_host)
    run_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if collector_fn is not None:
        collected = collector_fn(alias)
        actual = {
            "schema_version": SCHEMA_VERSION,
            "host_alias": alias,
            "generated_at": run_now.isoformat(timespec="seconds"),
            "services": _scrub_obj(list(collected.get("services", []))),
            "ports": _scrub_obj(list(collected.get("ports", []))),
            "domains": _scrub_obj(list(collected.get("domains", []))),
            "config_hashes": dict(collected.get("config_hashes", {})),
        }
    else:
        cmd = build_collect_readonly_command(config_files or [])
        rc, stdout, stderr = ssh_runner(alias, cmd, float(ssh_timeout))
        if rc != 0:
            raise RuntimeError(f"Read-only SSH collect failed (exit {rc}): {scrub_sensitive(stderr.strip())}")
        collected = parse_collected_sections(stdout)
        actual = {
            "schema_version": SCHEMA_VERSION,
            "host_alias": alias,
            "generated_at": run_now.isoformat(timespec="seconds"),
            "services": list(collected.get("services", [])),
            "ports": list(collected.get("ports", [])),
            "domains": list(collected.get("domains", [])),
            "config_hashes": dict(collected.get("config_hashes", {})),
        }

    atomic_write_text(out_actual, json.dumps(actual, ensure_ascii=False, indent=2) + "\n")
    atomic_write_text(out_md, render_one_page_markdown(actual))
    return actual


def validate_expected_schema(data: dict[str, Any]) -> dict[str, Any]:
    if data.get("schema_version") != EXPECTED_VERSION:
        raise ConfigError(f"expected.json schema_version must be {EXPECTED_VERSION!r}")
    req = data.get("required_services")
    allowed = data.get("allowed_services")
    ports = data.get("ports")
    hashes = data.get("config_hashes", {})
    if not isinstance(req, list) or not all(isinstance(s, str) and s.strip() for s in req):
        raise ConfigError("required_services must be a list of strings")
    if allowed is not None and (not isinstance(allowed, list) or not all(isinstance(s, str) and s.strip() for s in allowed)):
        raise ConfigError("allowed_services must be a list of strings")
    if not isinstance(ports, list):
        raise ConfigError("ports must be a list")
    v_ports = []
    for p in ports:
        if not isinstance(p, dict) or p.get("proto") not in ("tcp", "udp") or not isinstance(p.get("port"), int) or isinstance(p.get("port"), bool) or not (1 <= p["port"] <= 65535) or p.get("bind_scope") not in ("loopback", "private", "public"):
            raise ConfigError("Invalid port declaration in expected.json")
        v_ports.append({"proto": p["proto"], "port": p["port"], "bind_scope": p["bind_scope"]})
    if not isinstance(hashes, dict):
        raise ConfigError("config_hashes must be an object")
    v_hashes: dict[str, str] = {}
    for k, v in hashes.items():
        if not isinstance(k, str) or not SAFE_POSIX_PATH_RE.match(k) or not isinstance(v, str) or not SHA256_HEX_RE.match(v):
            raise ConfigError(f"Invalid config_hashes entry: {scrub_sensitive(str(k))}")
        v_hashes[k] = v.lower()
    return {
        "schema_version": EXPECTED_VERSION,
        "host_alias": scrub_sensitive(str(data.get("host_alias", "unknown"))),
        "required_services": list(req),
        "allowed_services": list(allowed) if allowed is not None else None,
        "ports": v_ports,
        "config_hashes": v_hashes,
    }


def diff_server_map(expected_raw: dict[str, Any], actual_raw: dict[str, Any]) -> dict[str, Any]:
    expected = validate_expected_schema(expected_raw)
    act_ports, act_svcs, act_hashes = actual_raw.get("ports"), actual_raw.get("services"), actual_raw.get("config_hashes", {})
    if not isinstance(act_ports, list) or not isinstance(act_svcs, list) or not isinstance(act_hashes, dict):
        raise ConfigError("actual.json missing required fields")

    scope_rank = {"loopback": 0, "private": 1, "public": 2}
    exp_port_map: dict[tuple[str, int], str] = {}
    for p in expected["ports"]:
        key = (p["proto"], p["port"])
        if key not in exp_port_map or scope_rank[p["bind_scope"]] > scope_rank[exp_port_map[key]]:
            exp_port_map[key] = p["bind_scope"]

    unexpected_ports = []
    for ap in act_ports:
        if not isinstance(ap, dict):
            continue
        key = (ap.get("proto"), ap.get("port"))
        scope = ap.get("bind_scope")
        proc = scrub_sensitive(str(ap.get("process", "unknown")))
        if key not in exp_port_map:
            unexpected_ports.append({"proto": key[0], "port": key[1], "bind_scope": scope, "process": proc, "reason": "undeclared_port"})
        elif scope_rank.get(scope, 2) > scope_rank[exp_port_map[key]]:
            unexpected_ports.append({"proto": key[0], "port": key[1], "bind_scope": scope, "expected_scope": exp_port_map[key], "process": proc, "reason": "scope_widened"})

    svc_map = {s["unit"]: s for s in act_svcs if isinstance(s, dict) and isinstance(s.get("unit"), str)}
    missing_services = []
    for req in expected["required_services"]:
        found = svc_map.get(req)
        if found is None:
            missing_services.append({"unit": scrub_sensitive(req), "reason": "missing"})
        elif found.get("active") != "active":
            missing_services.append({"unit": scrub_sensitive(req), "reason": "not_active", "active": scrub_sensitive(str(found.get("active"))), "sub": scrub_sensitive(str(found.get("sub")))})

    known_svcs = (set(expected["required_services"]) | set(expected["allowed_services"])) if expected["allowed_services"] is not None else None
    unexpected_or_restarting = []
    for unit, s in sorted(svc_map.items()):
        act, sub = scrub_sensitive(str(s.get("active", ""))), scrub_sensitive(str(s.get("sub", "")))
        safe_unit = scrub_sensitive(unit)
        if act == "failed" or sub == "failed":
            unexpected_or_restarting.append({"unit": safe_unit, "active": act, "sub": sub, "reason": "failed_service"})
        elif sub == "auto-restart" or (act == "activating" and "auto-restart" in sub):
            unexpected_or_restarting.append({"unit": safe_unit, "active": act, "sub": sub, "reason": "auto_restart_zombie"})
        elif known_svcs is not None and act == "active" and unit not in known_svcs:
            unexpected_or_restarting.append({"unit": safe_unit, "active": act, "sub": sub, "reason": "undeclared_service"})

    config_hash_drift = []
    for fpath, exp_sha in sorted(expected["config_hashes"].items()):
        act_sha = act_hashes.get(fpath)
        if not isinstance(act_sha, str) or not act_sha.strip():
            config_hash_drift.append({"path": scrub_sensitive(fpath), "expected_sha256": exp_sha, "actual_sha256": None, "reason": "missing"})
        elif act_sha.strip().lower() != exp_sha:
            config_hash_drift.append({"path": scrub_sensitive(fpath), "expected_sha256": exp_sha, "actual_sha256": act_sha.strip().lower(), "reason": "mismatch"})

    drift_count = len(unexpected_ports) + len(missing_services) + len(unexpected_or_restarting) + len(config_hash_drift)
    has_drift = drift_count > 0
    level = "green" if not has_drift else ("red" if (missing_services or any(p.get("bind_scope") == "public" for p in unexpected_ports)) else "orange")

    return {
        "schema_version": SCHEMA_VERSION,
        "host_alias": expected["host_alias"],
        "has_drift": has_drift,
        "drift_count": drift_count,
        "level": level,
        "unexpected_ports": unexpected_ports,
        "missing_services": missing_services,
        "unexpected_or_restarting_services": unexpected_or_restarting,
        "config_hash_drift": config_hash_drift,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="server_map.py", description="One-Page Server Map collector & declarative drift detector.")
    m = p.add_mutually_exclusive_group(required=True)
    m.add_argument("--collect", action="store_true")
    m.add_argument("--diff", action="store_true")
    p.add_argument("--ssh-host", type=str, default=None)
    p.add_argument("--out-actual", type=Path, default=None)
    p.add_argument("--out-md", type=Path, default=None)
    p.add_argument("--config-file", action="append", default=[])
    p.add_argument("--ssh-timeout", type=float, default=DEFAULT_SSH_TIMEOUT)
    p.add_argument("--expected", type=Path, default=None)
    p.add_argument("--actual", type=Path, default=None)
    p.add_argument("--precheck", action="store_true")
    p.add_argument("--json", action="store_true")
    return p


def main(
    argv: list[str] | None = None,
    *,
    now: datetime | None = None,
    ssh_runner: Callable[[str, str, float], tuple[int, str, str]] = default_ssh_runner,
    collector_fn: Callable[[str], dict[str, Any]] | None = None,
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
        if args.collect:
            if not args.ssh_host or not args.out_actual or not args.out_md:
                raise ConfigError("--collect requires --ssh-host, --out-actual, and --out-md")
            cfg_files = list(args.config_file or [])
            if args.expected is not None:
                for p in validate_expected_schema(read_json_strict(args.expected))["config_hashes"]:
                    if p not in cfg_files:
                        cfg_files.append(p)
            actual = collect_server_map(ssh_host=args.ssh_host, out_actual=args.out_actual, out_md=args.out_md, config_files=cfg_files, ssh_timeout=args.ssh_timeout, now=now, ssh_runner=ssh_runner, collector_fn=collector_fn)
            if args.json:
                print(json.dumps(actual, ensure_ascii=False, indent=2))
            return 0

        if not args.expected or not args.actual:
            raise ConfigError("--diff requires --expected and --actual")
        report = diff_server_map(read_json_strict(args.expected), read_json_strict(args.actual))
        if args.precheck:
            if report["has_drift"]:
                print(json.dumps(report, ensure_ascii=False, separators=(",", ":")))
                return 0
            if args.json:
                print(json.dumps(report, ensure_ascii=False, indent=2))
            return 1
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 2 if report["has_drift"] else 0
    except (ConfigError, Exception) as exc:
        print(f"error: {scrub_sensitive(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
