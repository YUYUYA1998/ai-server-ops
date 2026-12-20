---
name: ai-server-ops
description: AI-first zero-dependency Linux server operations trio: 0-Token debounced external watchdog & zero-sudo internal inspector, One-Page Server Map drift detector, and per-batch atomic release/rollback engine.
---

# ai-server-ops Skill

Use this skill when operating Linux servers with minimal footprint, zero third-party dependencies, and strict read-only / per-batch rollback safety boundaries.

## Tools & Execution Locations

1. `src/cloud_watchdog.py` (runs on operator workstation or control host)
   - `--mode external`: Probes HTTPS endpoints & certificate expiry using `./configs/targets.json` (template: `examples/targets.example.json`) with second-chance debounce (`flapped` never false-alarms), alert deduplication + cooldown + escalation break + `recovered` closure, optional peer dead-man switch (`--peer-summary`), and Chinese `plain_summary` with zero ASCII letters.
   - `--mode internal --ssh-host <alias>`: Zero-`sudo`, read-only SSH inspection collecting memory/swap, root disk usage + 30-day linear `disk_eta_days` (`null` unless span >= 24h and net growth > 0), `failed` / `activating (auto-restart)` zombie services, and log directory byte sizes.
2. `src/server_map.py` (runs on operator workstation or control host)
   - `--collect`: Read-only SSH snapshot producing sanitized `actual.json` and One-Page Server Map Markdown (bind scopes + short process names + config SHA-256 digests only; full scrubber strips IPv4, full & compressed IPv6, user paths, CLI secrets, emails, phones, and keys).
   - `--diff`: Compares `./configs/expected.json` (template: `examples/expected.example.json`) vs `actual.json` across 4 drift classes (`unexpected_ports`, `missing_services`, `unexpected_or_restarting_services`, `config_hash_drift`).
3. `src/release_kit.py` (**runs on the target Linux server**)
   - Driven by `/etc/ops/deploy.json` (template: `examples/deploy.example.json`).
   - All pre-flight checks run before stopping the live service; each batch binds isolated `before-release-<batch_id>` and `failed-release-<batch_id>` slots plus `pre_switch`/`post_switch` hashes so consecutive releases never collide or cross-rollback.
   - `verify` strictly checks service status, SQLite read-only integrity, HTTPS health probe, and exact release/proxy SHA-256 alignment against the active batch state (`applied` vs `prepared`/`rolled_back`/`aborted`).

## 0-Token `--precheck` Contract

- Exit `1`: Silent — healthy, yellow-only, flapped-only, inside cooldown, or zero drift (zero stdout output). Do not wake the LLM.
- Exit `0`: Actionable — new confirmed `orange`/`red`, level escalation, full `recovered` closure, stale peer summary, or baseline drift. Compact single-line sanitized JSON (including pure-Chinese `plain_summary` for watchdog) is printed to stdout.
- Exit `2`: Configuration, state, symlink, or argument error.

## Runnable CLI Examples

### Control Host — Watchdog & Server Map

```bash
# External 0-Token debounced sentinel (copy examples/targets.example.json -> ./configs/targets.json)
python3 -B src/cloud_watchdog.py --mode external --targets ./configs/targets.json --state-file ./state/watchdog-state.json --precheck

# Internal zero-sudo read-only inspection (uses ~/.ssh/config alias)
python3 -B src/cloud_watchdog.py --mode internal --ssh-host prod-web --core-service nginx.service --state-file ./state/watchdog-state.json --precheck

# Collect One-Page Server Map and diff against expected baseline (template: examples/expected.example.json)
python3 -B src/server_map.py --collect --ssh-host prod-web --out-actual ./state/actual.json --out-md ./state/server-map.md --expected ./configs/expected.json
python3 -B src/server_map.py --diff --expected ./configs/expected.json --actual ./state/actual.json --precheck
```

### Target Linux Server — Normal Release Workflow (do NOT run rollback after a passing apply)

```bash
python3 -B /opt/ops/release_kit.py validate --config /etc/ops/deploy.json
python3 -B /opt/ops/release_kit.py prepare  --config /etc/ops/deploy.json
python3 -B /opt/ops/release_kit.py apply    --config /etc/ops/deploy.json
python3 -B /opt/ops/release_kit.py verify   --config /etc/ops/deploy.json
```

### Target Linux Server — Emergency Rollback or Pre-Switch Cancel Only

```bash
python3 -B /opt/ops/release_kit.py rollback --config /etc/ops/deploy.json
python3 -B /opt/ops/release_kit.py verify   --config /etc/ops/deploy.json
```

## Safety Red Lines

- Never run `sudo` or write remote state during read-only inspection (`cloud_watchdog.py` / `server_map.py`).
- Never pass raw IP literals; always use `~/.ssh/config` host aliases.
- Never place `backup_root` inside `app_dir`, `release_dir`, `data_dir`, or `proxy_file`'s directory.
- Never execute `apply` or `rollback` on production servers without explicit operator authorization; `rollback` never overwrites `data_dir` or databases.
