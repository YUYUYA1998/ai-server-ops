"""Offline unit tests, R2 B1-B4 regressions & automated privacy-leak self-check for ai-server-ops."""

from __future__ import annotations

from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import sqlite3
import tempfile
import unittest
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
ASCII_LETTER_RE = re.compile(r"[A-Za-z]")


def _load_mod(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cloud_watchdog = _load_mod("pub_cloud_watchdog_r2", SRC_DIR / "cloud_watchdog.py")
server_map = _load_mod("pub_server_map_r2", SRC_DIR / "server_map.py")
release_kit = _load_mod("pub_release_kit_r2", SRC_DIR / "release_kit.py")


class FakeExecutor:
    def __init__(self, *, active: bool = True, fail_nginx: bool = False, probe_ok: bool = True) -> None:
        self.active = active
        self.fail_nginx = fail_nginx
        self.probe_ok = probe_ok

    def stop_service(self, unit: str) -> None:
        self.active = False

    def start_service(self, unit: str) -> None:
        self.active = True

    def is_service_active(self, unit: str) -> bool:
        return self.active

    def nginx_test(self) -> None:
        if self.fail_nginx:
            raise release_kit.ReleaseError("mock nginx -t failed")

    def nginx_reload(self) -> None:
        return None

    def probe_https(self, url: str, expected_codes: list[int], timeout: float) -> dict[str, Any]:
        if self.probe_ok:
            return {"ok": True, "http_code": expected_codes[0], "error": None}
        return {"ok": False, "http_code": 502, "error": "upstream down"}


class TestPublicPrivacySelfCheck(unittest.TestCase):
    """Scan every file in the public repo tree to guarantee zero private/PII leaks."""

    def test_zero_forbidden_terms_or_pii_in_public_repo(self) -> None:
        forbidden_words = [
            "yu" + "yu",
            "\u6e14" + "\u6e14",
            "yong" + "fu",
            "\u6c38" + "\u5b5a",
            "qy" + "aigc",
            "yf" + "jykj",
            "jia" + "he",
            "guang" + "yuanji",
            "YU" + "YU" + "1998",
            "YU" + "YU" + "YA1998",
            "Admin" + "istrator",
            "F:\\" + "\u6e14",
            "D:\\" + "Dev" + "Tools",
            "Dev" + "Tools",
            "#" + "302",
            "#" + "383",
            "#" + "532",
            "#" + "592",
        ]
        ipv4_re = re.compile(r"(?<![0-9.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![0-9.])")
        akid_re = re.compile(r"(?<![A-Za-z0-9_])" + "AK" + "ID[A-Za-z0-9]{8,}(?![A-Za-z0-9_])")
        phone_re = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
        email_re = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

        scanned = 0
        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            scanned += 1
            text = path.read_text(encoding="utf-8")
            lower = text.lower()
            rel = path.relative_to(REPO_ROOT).as_posix()

            for word in forbidden_words:
                self.assertNotIn(word.lower(), lower, f"Forbidden token found in {rel}")
            self.assertIsNone(ipv4_re.search(text), f"Literal IPv4 found in {rel}")
            self.assertIsNone(akid_re.search(text), f"Cloud AKID found in {rel}")
            self.assertIsNone(phone_re.search(text), f"Phone number found in {rel}")
            self.assertIsNone(email_re.search(text), f"Email literal found in {rel}")

        self.assertGreaterEqual(scanned, 10)


class TestPublicCloudWatchdog(unittest.TestCase):
    def _write_targets(self, path: Path, now: datetime) -> None:
        payload = {
            "config_version": "1.0",
            "groups": [
                {
                    "id": "web-a",
                    "display_name": "Web A",
                    "endpoints": [
                        {"name": "api", "url": "https://api.example.invalid/health", "expected_codes": [200], "critical": True},
                        {"name": "panel", "url": "https://panel.example.invalid/health", "expected_codes": [200], "critical": False},
                    ],
                    "renewals": [{"asset": "host-a", "expires_on": (now.date() + timedelta(days=90)).isoformat()}],
                }
            ],
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def test_external_debounce_cooldown_escalation_recovery_plain_summary_and_peer(self) -> None:
        t0 = datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            targets = root / "targets.json"
            state = root / "state.json"
            self._write_targets(targets, t0)

            # 1) Single glitch -> flapped, precheck exits 1 with ZERO stdout
            seen: dict[str, int] = {}

            def glitch_probe(ep: dict[str, Any], timeout: float, dt: datetime) -> dict[str, Any]:
                seen[ep["name"]] = seen.get(ep["name"], 0) + 1
                if ep["name"] == "api" and seen["api"] == 1:
                    return {"ok": False, "http_code": None, "latency_ms": 50, "tls_days_left": None, "tls_error": False, "error": "timeout"}
                return {"ok": True, "http_code": 200, "latency_ms": 20, "tls_days_left": 60, "tls_error": False, "error": None}

            silent_buf = io.StringIO()
            with redirect_stdout(silent_buf):
                rc0 = cloud_watchdog.main(
                    ["--mode", "external", "--targets", str(targets), "--state-file", str(state), "--retry-delay", "0", "--precheck"],
                    now=t0,
                    probe_fn=glitch_probe,
                )
            self.assertEqual(rc0, 1)
            self.assertEqual(silent_buf.getvalue(), "")
            self.assertEqual(seen["api"], 2)
            self.assertEqual(seen["panel"], 1)

            # 2) Confirmed orange alert -> precheck exits 0 with pure-Chinese plain_summary
            def panel_down(ep: dict[str, Any], timeout: float, dt: datetime) -> dict[str, Any]:
                if ep["name"] == "panel":
                    return {"ok": False, "http_code": 503, "latency_ms": 30, "tls_days_left": 50, "tls_error": False, "error": "503"}
                return {"ok": True, "http_code": 200, "latency_ms": 20, "tls_days_left": 60, "tls_error": False, "error": None}

            out1 = io.StringIO()
            with redirect_stdout(out1):
                rc1 = cloud_watchdog.main(
                    ["--mode", "external", "--targets", str(targets), "--state-file", str(state), "--retry-delay", "0", "--precheck"],
                    now=t0 + timedelta(minutes=10),
                    probe_fn=panel_down,
                )
            self.assertEqual(rc1, 0)
            p1 = json.loads(out1.getvalue().strip())
            self.assertEqual(p1["event_type"], "alert")
            self.assertTrue(p1["plain_summary"])
            self.assertIsNone(ASCII_LETTER_RE.search(p1["plain_summary"]))

            # 3) Cooldown suppresses within 120m -> exits 1 with zero stdout
            cd_buf = io.StringIO()
            with redirect_stdout(cd_buf):
                rc_cd = cloud_watchdog.main(
                    ["--mode", "external", "--targets", str(targets), "--state-file", str(state), "--retry-delay", "0", "--precheck"],
                    now=t0 + timedelta(minutes=40),
                    probe_fn=panel_down,
                )
            self.assertEqual(rc_cd, 1)
            self.assertEqual(cd_buf.getvalue(), "")

            # 4) Escalation orange -> red breaks cooldown -> exits 0 with plain_summary
            def panel_red(ep: dict[str, Any], timeout: float, dt: datetime) -> dict[str, Any]:
                if ep["name"] == "panel":
                    return {"ok": False, "http_code": 503, "latency_ms": 30, "tls_days_left": 1, "tls_error": True, "error": "cert invalid"}
                return {"ok": True, "http_code": 200, "latency_ms": 20, "tls_days_left": 60, "tls_error": False, "error": None}

            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc2 = cloud_watchdog.main(
                    ["--mode", "external", "--targets", str(targets), "--state-file", str(state), "--retry-delay", "0", "--precheck"],
                    now=t0 + timedelta(minutes=50),
                    probe_fn=panel_red,
                )
            self.assertEqual(rc2, 0)
            p2 = json.loads(out2.getvalue().strip())
            self.assertEqual(p2["event_type"], "escalated")
            self.assertTrue(p2["plain_summary"])
            self.assertIsNone(ASCII_LETTER_RE.search(p2["plain_summary"]))

            # 5) Full recovery -> recovered event exits 0 with plain_summary
            def all_ok(ep: dict[str, Any], timeout: float, dt: datetime) -> dict[str, Any]:
                return {"ok": True, "http_code": 200, "latency_ms": 15, "tls_days_left": 60, "tls_error": False, "error": None}

            out3 = io.StringIO()
            with redirect_stdout(out3):
                rc3 = cloud_watchdog.main(
                    ["--mode", "external", "--targets", str(targets), "--state-file", str(state), "--retry-delay", "0", "--precheck"],
                    now=t0 + timedelta(minutes=60),
                    probe_fn=all_ok,
                )
            self.assertEqual(rc3, 0)
            p3 = json.loads(out3.getvalue().strip())
            self.assertEqual(p3["event_type"], "recovered")
            self.assertTrue(p3["plain_summary"])
            self.assertIsNone(ASCII_LETTER_RE.search(p3["plain_summary"]))

            # 6) Stale peer summary triggers orange peer_summary_stale
            peer = root / "peer.json"
            peer.write_text(json.dumps({"generated_at": (t0 - timedelta(hours=4)).isoformat(timespec="seconds")}), encoding="utf-8")
            res_peer = cloud_watchdog.run_external_mode(
                targets_file=targets,
                state_file=state,
                peer_summary=peer,
                retry_delay=0,
                now=t0 + timedelta(minutes=70),
                probe_fn=all_ok,
            )
            self.assertTrue(res_peer["should_wake"])
            self.assertEqual(res_peer["peer_check"]["code"], "peer_summary_stale")
            self.assertTrue(res_peer["plain_summary"])
            self.assertIsNone(ASCII_LETTER_RE.search(res_peer["plain_summary"]))

    def test_internal_mode_zero_sudo_eta_zombies_and_plain_summary(self) -> None:
        t0 = datetime(2026, 12, 19, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(days=2)
        gb = 1024 ** 3

        def out_for(used_gb: int, avail_gb: int, zombie: bool) -> str:
            tot = (used_gb + avail_gb) * gb
            sysd = "bg-worker.service loaded activating auto-restart BG\nnginx.service loaded failed failed Web\n" if zombie else ""
            return (
                "===FREE===\n"
                f"Mem: {8*gb} {4*gb} {2*gb} 0 {2*gb} {4*gb}\n"
                f"Swap: {2*gb} 0 {2*gb}\n"
                "===DF===\n"
                f"/dev/vda1 {tot} {used_gb*gb} {avail_gb*gb} 40% /\n"
                "===SYSTEMD===\n"
                f"{sysd}"
                "===DU===\n"
                "409600\t/var/log\n"
            )

        with tempfile.TemporaryDirectory() as td:
            st = Path(td) / "state.json"

            def run1(host: str, cmd: str, timeout: float) -> tuple[int, str, str]:
                self.assertNotIn("sudo", cmd)
                return 0, out_for(20, 80, False), ""

            r1 = cloud_watchdog.run_internal_mode(ssh_host="prod-web", state_file=st, now=t0, ssh_runner=run1)
            self.assertIsNone(r1["disk"]["disk_eta_days"])
            self.assertTrue(r1["plain_summary"])
            self.assertIsNone(ASCII_LETTER_RE.search(r1["plain_summary"]))

            r2 = cloud_watchdog.run_internal_mode(
                ssh_host="prod-web",
                state_file=st,
                core_services=["nginx.service"],
                now=t1,
                ssh_runner=lambda h, c, to: (0, out_for(40, 60, True), ""),
            )
            self.assertAlmostEqual(r2["disk"]["disk_eta_days"], 6.0, places=1)
            self.assertEqual(r2["overall_level"], "red")
            self.assertEqual(len(r2["abnormal_services"]), 2)
            self.assertTrue(r2["plain_summary"])
            self.assertIsNone(ASCII_LETTER_RE.search(r2["plain_summary"]))


class TestPublicScrubServerMapAndReleaseKit(unittest.TestCase):
    def test_b2_and_b4_unified_ipv6_and_full_scrubbing(self) -> None:
        fake_ip = ".".join(["203", "0", "113", "7"])
        fake_v6_comp = "2001:db8::4"
        fake_v6_loop = "::1"
        fake_v6_link = "fe80::1"
        fake_v6_full = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        fake_ak = "AK" + "ID9876543210XYZ"
        fake_phone = "139" + "1234" + "5678"
        fake_email = "user" + "@" + "example.invalid"
        fake_pem = "-----BEGIN " + "EC " + "PRIVATE KEY-----"
        raw = (
            f"2026-12-21T12:34:56Z {fake_ip}:443 {fake_v6_comp} {fake_v6_loop} {fake_v6_link} {fake_v6_full} "
            f"--auth-key topSecret99 -p cliPass88 token=tok123 password=pw123 "
            f"{fake_ak} {fake_phone} {fake_email} {fake_pem} "
            r"C:\Users\Sample\Documents\test /home/demo/key.txt"
        )
        leaks = (
            fake_ip,
            fake_v6_comp,
            fake_v6_loop,
            fake_v6_link,
            fake_v6_full,
            "topSecret99",
            "cliPass88",
            "tok123",
            "pw123",
            fake_ak,
            fake_phone,
            fake_email,
            fake_pem,
            "Sample",
            "demo",
        )
        for mod in (cloud_watchdog, server_map):
            cleaned = mod.scrub_sensitive(raw)
            self.assertIn("12:34:56", cleaned)
            for leak in leaks:
                self.assertNotIn(leak, cleaned)

    def test_server_map_collect_and_four_drift_classes(self) -> None:
        pub_ip = ".".join(["198", "51", "100", "9"])
        loop_ip = ".".join(["127", "0", "0", "1"])
        zero_ip = ".".join(["0", "0", "0", "0"])
        raw_ssh = (
            "===SERVICES===\n"
            "nginx.service loaded active running Nginx\n"
            "app-api.service loaded active running API\n"
            "ssh.service loaded active running SSH\n"
            "===PORTS===\n"
            f'tcp LISTEN 0 511 {zero_ip}:443 {zero_ip}:* users:(("nginx",pid=1,fd=1))\n'
            f'tcp LISTEN 0 128 {pub_ip}:22 {zero_ip}:* users:(("sshd",pid=2,fd=2))\n'
            f'tcp LISTEN 0 128 {loop_ip}:8080 {zero_ip}:* users:(("app",pid=3,fd=3))\n'
            "===DOMAINS===\n"
            "server_name api.example.invalid;\n"
            f"proxy_pass http://{loop_ip}:8080;\n"
            "===HASHES===\n"
            + ("c" * 64)
            + "  /etc/nginx/nginx.conf\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            act_p, md_p, exp_p = root / "actual.json", root / "map.md", root / "expected.json"
            self.assertEqual(
                server_map.main(
                    ["--collect", "--ssh-host", "prod-web", "--out-actual", str(act_p), "--out-md", str(md_p), "--config-file", "/etc/nginx/nginx.conf"],
                    ssh_runner=lambda h, c, t: (0, raw_ssh, ""),
                ),
                0,
            )
            self.assertNotIn(pub_ip, act_p.read_text(encoding="utf-8"))
            self.assertNotIn(pub_ip, md_p.read_text(encoding="utf-8"))

            exp_data = {
                "schema_version": "1.0",
                "host_alias": "prod-web",
                "required_services": ["nginx.service", "app-api.service"],
                "allowed_services": ["ssh.service"],
                "ports": [
                    {"proto": "tcp", "port": 22, "bind_scope": "public"},
                    {"proto": "tcp", "port": 443, "bind_scope": "public"},
                    {"proto": "tcp", "port": 8080, "bind_scope": "loopback"},
                ],
                "config_hashes": {"/etc/nginx/nginx.conf": "c" * 64},
            }
            exp_p.write_text(json.dumps(exp_data), encoding="utf-8")

            with redirect_stdout(io.StringIO()):
                self.assertEqual(server_map.main(["--diff", "--expected", str(exp_p), "--actual", str(act_p)]), 0)
            self.assertEqual(server_map.main(["--diff", "--expected", str(exp_p), "--actual", str(act_p), "--precheck"]), 1)

            drifted = json.loads(act_p.read_text(encoding="utf-8"))
            drifted["ports"].append({"proto": "tcp", "port": 7777, "bind_scope": "public", "process": "extra"})
            drifted["services"].append({"unit": "crasher.service", "load": "loaded", "active": "activating", "sub": "auto-restart"})
            drifted["services"] = [s for s in drifted["services"] if s["unit"] != "app-api.service"]
            drifted["config_hashes"]["/etc/nginx/nginx.conf"] = "d" * 64
            drift_p = root / "drift.json"
            drift_p.write_text(json.dumps(drifted), encoding="utf-8")

            out_pre = io.StringIO()
            with redirect_stdout(out_pre):
                self.assertEqual(server_map.main(["--diff", "--expected", str(exp_p), "--actual", str(drift_p), "--precheck"]), 0)
            rep = json.loads(out_pre.getvalue().strip())
            self.assertEqual(len(rep["unexpected_ports"]), 1)
            self.assertEqual(len(rep["missing_services"]), 1)
            self.assertEqual(len(rep["unexpected_or_restarting_services"]), 1)
            self.assertEqual(len(rep["config_hash_drift"]), 1)

    def test_b1_consecutive_releases_pre_post_rollback_and_mixed_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app_dir = root / "srv" / "app"
            rel_dir, cand_dir, data_dir = app_dir / "release", app_dir / "candidate", app_dir / "data"
            bk_root, proxy_dir = root / "backups", root / "nginx"
            for d in (rel_dir, cand_dir, data_dir, bk_root, proxy_dir):
                d.mkdir(parents=True, exist_ok=True)
            (rel_dir / "ver.txt").write_text("old", encoding="utf-8")
            (cand_dir / "ver.txt").write_text("new", encoding="utf-8")
            db = data_dir / "app.db"
            conn = sqlite3.connect(str(db))
            try:
                conn.execute("CREATE TABLE t (v TEXT)")
                conn.execute("INSERT INTO t VALUES ('keep-me')")
                conn.commit()
            finally:
                conn.close()

            pfile, pcand = proxy_dir / "app.conf", app_dir / "cand.conf"
            pfile.write_text("old-proxy\n", encoding="utf-8")
            pcand.write_text("new-proxy\n", encoding="utf-8")
            cfg_dict = {
                "config_version": "1.0",
                "app_name": "app",
                "unit": "app.service",
                "app_dir": str(app_dir),
                "release_dir": str(rel_dir),
                "data_dir": str(data_dir),
                "backup_root": str(bk_root),
                "proxy_file": str(pfile),
                "proxy_candidate": str(pcand),
                "proxy_sha256": hashlib.sha256(pcand.read_bytes()).hexdigest(),
                "candidate_dir": str(cand_dir),
                "health_url": "https://api.example.invalid/health",
                "expected_codes": [200],
                "sqlite_dbs": ["app.db"],
            }
            cfg_p = root / "deploy.json"
            cfg_p.write_text(json.dumps(cfg_dict), encoding="utf-8")

            ex = FakeExecutor(active=True, probe_ok=True)
            # Batch 1: old -> new
            with redirect_stdout(io.StringIO()):
                self.assertEqual(release_kit.main(["prepare", "--config", str(cfg_p), "--batch-id", "one"], executor=ex), 0)
                self.assertEqual(release_kit.main(["apply", "--config", str(cfg_p)], executor=ex), 0)
                self.assertEqual(release_kit.main(["verify", "--config", str(cfg_p)], executor=ex), 0)
            self.assertEqual((rel_dir / "ver.txt").read_text(encoding="utf-8"), "new")
            self.assertEqual(pfile.read_text(encoding="utf-8"), "new-proxy\n")

            # Batch 2 pre-switch cancel -> keeps new/new and restarts service
            cand_dir.mkdir(parents=True, exist_ok=True)
            (cand_dir / "ver.txt").write_text("next-cancel", encoding="utf-8")
            pcand.write_text("next-proxy\n", encoding="utf-8")
            cfg_dict["proxy_sha256"] = hashlib.sha256(pcand.read_bytes()).hexdigest()
            cfg_p.write_text(json.dumps(cfg_dict), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(release_kit.main(["prepare", "--config", str(cfg_p), "--batch-id", "two-cancel"], executor=ex), 0)
                self.assertFalse(ex.active)
                self.assertEqual(release_kit.main(["rollback", "--config", str(cfg_p)], executor=ex), 0)
                self.assertEqual(release_kit.main(["verify", "--config", str(cfg_p)], executor=ex), 0)
            self.assertTrue(ex.active)
            self.assertEqual((rel_dir / "ver.txt").read_text(encoding="utf-8"), "new")
            self.assertEqual(pfile.read_text(encoding="utf-8"), "new-proxy\n")

            # Batch 2 consecutive release: new -> next
            (cand_dir / "ver.txt").write_text("next", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(release_kit.main(["prepare", "--config", str(cfg_p), "--batch-id", "two"], executor=ex), 0)
                self.assertEqual(release_kit.main(["apply", "--config", str(cfg_p)], executor=ex), 0)
                self.assertEqual(release_kit.main(["verify", "--config", str(cfg_p)], executor=ex), 0)
            self.assertEqual((rel_dir / "ver.txt").read_text(encoding="utf-8"), "next")
            self.assertEqual(pfile.read_text(encoding="utf-8"), "next-proxy\n")

            # Write new DB row after release, then double idempotent rollback -> new/new, DB unchanged
            conn = sqlite3.connect(str(db))
            try:
                conn.execute("INSERT INTO t VALUES ('post-release')")
                conn.commit()
            finally:
                conn.close()
            db_sha = hashlib.sha256(db.read_bytes()).hexdigest()

            with redirect_stdout(io.StringIO()):
                self.assertEqual(release_kit.main(["rollback", "--config", str(cfg_p)], executor=ex), 0)
                self.assertEqual(release_kit.main(["rollback", "--config", str(cfg_p)], executor=ex), 0)
                self.assertEqual(release_kit.main(["verify", "--config", str(cfg_p)], executor=ex), 0)
            self.assertEqual((rel_dir / "ver.txt").read_text(encoding="utf-8"), "new")
            self.assertEqual(pfile.read_text(encoding="utf-8"), "new-proxy\n")
            self.assertEqual(hashlib.sha256(db.read_bytes()).hexdigest(), db_sha)

            # Mixed version (program tampered to old while proxy stays new) -> verify MUST fail non-zero
            (rel_dir / "ver.txt").write_text("old", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertNotEqual(release_kit.main(["verify", "--config", str(cfg_p)], executor=ex), 0)

    def test_release_kit_nginx_failure_auto_rollback_and_nested_backup_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app_dir = root / "srv" / "app"
            rel_dir, cand_dir, data_dir = app_dir / "release", app_dir / "candidate", app_dir / "data"
            bk_root, proxy_dir = root / "backups", root / "nginx"
            for d in (rel_dir, cand_dir, data_dir, bk_root, proxy_dir):
                d.mkdir(parents=True, exist_ok=True)
            (rel_dir / "ver.txt").write_text("v1", encoding="utf-8")
            (cand_dir / "ver.txt").write_text("v2", encoding="utf-8")
            pfile, pcand = proxy_dir / "app.conf", app_dir / "cand.conf"
            pfile.write_text("# v1\n", encoding="utf-8")
            pcand.write_text("# v2\n", encoding="utf-8")

            bad_cfg = root / "bad.json"
            bad_cfg.write_text(
                json.dumps(
                    {
                        "config_version": "1.0",
                        "app_name": "app",
                        "unit": "app.service",
                        "app_dir": str(app_dir),
                        "release_dir": str(rel_dir),
                        "data_dir": str(data_dir),
                        "backup_root": str(app_dir / "bad-bk"),
                        "candidate_dir": str(cand_dir),
                        "health_url": "https://api.example.invalid/health",
                        "expected_codes": [200],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(release_kit.ReleaseError):
                release_kit.load_and_validate_deploy_config(bad_cfg)

            cfg_p = root / "deploy.json"
            cfg_p.write_text(
                json.dumps(
                    {
                        "config_version": "1.0",
                        "app_name": "app",
                        "unit": "app.service",
                        "app_dir": str(app_dir),
                        "release_dir": str(rel_dir),
                        "data_dir": str(data_dir),
                        "backup_root": str(bk_root),
                        "proxy_file": str(pfile),
                        "proxy_candidate": str(pcand),
                        "proxy_sha256": hashlib.sha256(pcand.read_bytes()).hexdigest(),
                        "candidate_dir": str(cand_dir),
                        "health_url": "https://api.example.invalid/health",
                        "expected_codes": [200],
                    }
                ),
                encoding="utf-8",
            )

            class SelectiveNginxExec(FakeExecutor):
                def nginx_test(self) -> None:
                    if pfile.read_text(encoding="utf-8") == "# v2\n":
                        raise release_kit.ReleaseError("bad v2 nginx config")

            sel = SelectiveNginxExec(active=True, probe_ok=True)
            cfg = release_kit.load_and_validate_deploy_config(cfg_p)
            release_kit.cmd_prepare(cfg, sel, batch_id="r01")
            res = release_kit.cmd_apply(cfg, sel)
            self.assertFalse(res["ok"])
            self.assertTrue(res["rolled_back"])
            self.assertEqual((rel_dir / "ver.txt").read_text(encoding="utf-8"), "v1")
            self.assertEqual(pfile.read_text(encoding="utf-8"), "# v1\n")
            ver = release_kit.cmd_verify(cfg, sel)
            self.assertTrue(ver["ok"])

    def test_verify_rejects_mismatched_or_missing_batch_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app_dir = root / "srv" / "app"
            rel_dir, cand_dir, data_dir = app_dir / "release", app_dir / "candidate", app_dir / "data"
            bk_root, proxy_dir = root / "backups", root / "nginx"
            for d in (rel_dir, cand_dir, data_dir, bk_root, proxy_dir):
                d.mkdir(parents=True, exist_ok=True)
            (rel_dir / "ver.txt").write_text("old", encoding="utf-8")
            (cand_dir / "ver.txt").write_text("new", encoding="utf-8")
            pfile, pcand = proxy_dir / "app.conf", app_dir / "cand.conf"
            pfile.write_text("old-p\n", encoding="utf-8")
            pcand.write_text("new-p\n", encoding="utf-8")
            cfg_dict = {
                "config_version": "1.0",
                "app_name": "app",
                "unit": "app.service",
                "app_dir": str(app_dir),
                "release_dir": str(rel_dir),
                "data_dir": str(data_dir),
                "backup_root": str(bk_root),
                "proxy_file": str(pfile),
                "proxy_candidate": str(pcand),
                "proxy_sha256": hashlib.sha256(pcand.read_bytes()).hexdigest(),
                "candidate_dir": str(cand_dir),
                "health_url": "https://api.example.invalid/health",
                "expected_codes": [200],
            }
            cfg_p = root / "deploy.json"
            cfg_p.write_text(json.dumps(cfg_dict), encoding="utf-8")
            ex = FakeExecutor(active=True, probe_ok=True)

            with redirect_stdout(io.StringIO()):
                self.assertEqual(release_kit.main(["prepare", "--config", str(cfg_p), "--batch-id", "one"], executor=ex), 0)
                self.assertEqual(release_kit.main(["apply", "--config", str(cfg_p)], executor=ex), 0)
                cand_dir.mkdir(parents=True, exist_ok=True)
                (cand_dir / "ver.txt").write_text("next", encoding="utf-8")
                pcand.write_text("next-p\n", encoding="utf-8")
                cfg_dict["proxy_sha256"] = hashlib.sha256(pcand.read_bytes()).hexdigest()
                cfg_p.write_text(json.dumps(cfg_dict), encoding="utf-8")
                self.assertEqual(release_kit.main(["prepare", "--config", str(cfg_p), "--batch-id", "two"], executor=ex), 0)
                self.assertEqual(release_kit.main(["apply", "--config", str(cfg_p)], executor=ex), 0)
                self.assertEqual(release_kit.main(["verify", "--config", str(cfg_p)], executor=ex), 0)

            state_two = bk_root / "two" / "release-state.json"
            orig_bytes = state_two.read_bytes()

            # Overwrite batch two state with batch one applied state -> must fail non-zero
            state_two.write_bytes((bk_root / "one" / "release-state.json").read_bytes())
            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                rc1 = release_kit.main(["verify", "--config", str(cfg_p)], executor=ex)
            self.assertNotEqual(rc1, 0)
            res1 = json.loads(buf1.getvalue())
            self.assertFalse(res1["ok"])
            self.assertTrue(any("batch_id mismatch" in r for r in res1["mismatch_reasons"]))

            # Missing batch_id in state -> must fail non-zero
            st_obj = json.loads(orig_bytes.decode("utf-8"))
            st_obj.pop("batch_id", None)
            state_two.write_text(json.dumps(st_obj), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = release_kit.main(["verify", "--config", str(cfg_p)], executor=ex)
            self.assertNotEqual(rc2, 0)
            res2 = json.loads(buf2.getvalue())
            self.assertFalse(res2["ok"])
            self.assertTrue(any("missing valid batch_id" in r for r in res2["mismatch_reasons"]))

            # Restore matching state -> passes again
            state_two.write_bytes(orig_bytes)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(release_kit.main(["verify", "--config", str(cfg_p)], executor=ex), 0)


if __name__ == "__main__":
    unittest.main()
