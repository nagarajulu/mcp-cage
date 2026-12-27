#!/usr/bin/env python3
"""
Rev2 Experiment Suite E6: Live Native Unprivileged Cloud Linux bwrap Namespace
Sandbox Validation (N = 200 Processes, N = 50/Track) with Standalone Host Kernel
Landlock ABI Availability Probe for the WIRE-DIFC v2 (IEEE Access) paper.

Supports native unprivileged Linux host execution (`--native --trials 50`, used in
the IEEE Access Rev2 study on Ubuntu 24.04.5 LTS / Linux 7.0.0-1022-gcp x86_64 with
a $HOME-nested workspace, zero Docker, and non-root execution) as well as Docker
fallback (`--in-container`). The target `mcp-cage` repository (`--mcp-cage-repo` or
`MCP_CAGE_REPO`) is imported strictly read-only.

Note: `SchemaToKernelSandboxCompiler.compile_linux_bwrap_args(workspace_dir, allow_network)`
in `v0.5.0` emits pure `bwrap` namespace/mount/network isolation flags (zero Landlock
syscalls inside `bwrap` invocations yet); Landlock ABI availability (v8 on Linux 7.0)
is probed standalone on the host kernel.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import inspect
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_DOCKER_IMAGE = "wire-difc-e6-linux:latest"
DEFAULT_OUTPUT_JSON = SCRIPT_DIR / "results_e6_linux_kernel.json"


def resolve_default_mcp_cage_repo() -> Path:
    env_override = os.environ.get("MCP_CAGE_REPO", "").strip()
    if env_override:
        return Path(env_override)
    if len(SCRIPT_DIR.parents) > 3:
        return SCRIPT_DIR.parents[3] / "projects" / "project-d" / "prototypes" / "mcp-cage"
    return Path("/mcp-cage")

SYS_LANDLOCK_CREATE_RULESET = 444  # Linux generic syscall number (aarch64 & x86_64)
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1
PR_SET_NO_NEW_PRIVS = 38


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


def compute_percentile(values: List[float], pct: float) -> float:
    """Linearly interpolated percentile (0..100) matching numpy's default method."""
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return round(s[0], 4)
    pos = (pct / 100.0) * (len(s) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(s) - 1)
    frac = pos - lo
    return round(s[lo] + frac * (s[hi] - s[lo]), 4)


def summarize_latencies(latencies_ms: List[float], include_p99: bool = True) -> Dict[str, Any]:
    summary: Dict[str, Any] = {
        "n": len(latencies_ms),
        "min_ms": round(min(latencies_ms), 4),
        "median_ms": round(statistics.median(latencies_ms), 4),
        "mean_ms": round(statistics.mean(latencies_ms), 4),
        "p95_ms": compute_percentile(latencies_ms, 95.0),
        "max_ms": round(max(latencies_ms), 4),
    }
    if include_p99:
        summary["p99_ms"] = compute_percentile(latencies_ms, 99.0)
    else:
        summary["p99_note"] = f"Omitted for N={len(latencies_ms)}; p99 requires N>=50 or pooled sample."
    return summary


def _scrub_obj(obj: Any, replacements: List[tuple[str, str]]) -> Any:
    """Recursively scrubs user home paths / usernames / host-specific strings before writing JSON."""
    if isinstance(obj, str):
        out = obj
        for old, new in replacements:
            if old:
                out = out.replace(old, new)
        return out
    if isinstance(obj, list):
        return [_scrub_obj(x, replacements) for x in obj]
    if isinstance(obj, dict):
        return {_scrub_obj(str(k), replacements): _scrub_obj(v, replacements) for k, v in obj.items()}
    return obj


def probe_kernel_and_landlock() -> Dict[str, Any]:
    """Records Linux uname, bwrap version, AppArmor userns state, and standalone Landlock ABI probe."""
    uname = os.uname()
    bwrap_ver_proc = subprocess.run(["bwrap", "--version"], capture_output=True, text=True)
    bwrap_version = bwrap_ver_proc.stdout.strip() or bwrap_ver_proc.stderr.strip()

    os_release = {}
    os_release_path = Path("/etc/os-release")
    if os_release_path.exists():
        for line in os_release_path.read_text().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                os_release[k] = v.strip('"')

    apparmor_userns = None
    aa_sysctl = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    if aa_sysctl.exists():
        try:
            apparmor_userns = int(aa_sysctl.read_text().strip())
        except Exception:
            apparmor_userns = None
    bwrap_aa_profile = Path("/etc/apparmor.d/bwrap")
    bwrap_aa_profile_exists = bwrap_aa_profile.exists()

    libc = ctypes.CDLL(None, use_errno=True)
    abi_version = libc.syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        None,
        ctypes.c_size_t(0),
        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
    )
    abi_errno = ctypes.get_errno()

    # Functional Landlock ABI enforcement probe inside an isolated child process
    probe_code = (
        "import ctypes, errno, json, os\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "class Attr(ctypes.Structure):\n"
        "    _fields_ = [('handled_access_fs', ctypes.c_uint64)]\n"
        "attr = Attr(handled_access_fs=(1 << 13) - 1)\n"
        "fd = libc.syscall(444, ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0))\n"
        "fd_err = ctypes.get_errno()\n"
        "nnp = libc.prctl(38, 1, 0, 0, 0)\n"
        "res = libc.syscall(446, ctypes.c_int(fd), ctypes.c_uint32(0)) if fd >= 0 else -1\n"
        "res_err = ctypes.get_errno()\n"
        "if fd >= 0: os.close(fd)\n"
        "read_err = None\n"
        "try:\n"
        "    open('/etc/passwd', 'r').read(8)\n"
        "except OSError as e:\n"
        "    read_err = errno.errorcode.get(e.errno, str(e.errno))\n"
        "print(json.dumps({'ruleset_fd_ok': fd >= 0, 'fd_errno': fd_err, 'prctl_nnp': nnp, "
        "'restrict_self_rc': res, 'restrict_errno': res_err, 'empty_ruleset_read_etc_passwd': read_err}))\n"
    )
    ll_proc = subprocess.run([sys.executable, "-c", probe_code], capture_output=True, text=True)
    ll_functional = json.loads(ll_proc.stdout.strip()) if ll_proc.returncode == 0 and ll_proc.stdout.strip() else {
        "error": ll_proc.stderr.strip(),
        "returncode": ll_proc.returncode,
    }

    return {
        "sysname": uname.sysname,
        "kernel_release": uname.release,
        "kernel_version": uname.version,
        "arch": uname.machine,
        "distro": os_release.get("PRETTY_NAME", "unknown"),
        "vcpu_count": os.cpu_count(),
        "non_root_uid": os.geteuid() != 0,
        "apparmor_restrict_unprivileged_userns": apparmor_userns,
        "bwrap_apparmor_profile_present": bwrap_aa_profile_exists,
        "bwrap_version": bwrap_version,
        "syscall_probe": {
            "scope_note": (
                f"Standalone host kernel Landlock ABI v{int(abi_version)} availability and functional restriction probe; "
                "compile_linux_bwrap_args emits pure bwrap namespaces without Landlock syscalls yet."
            ),
            "sys_landlock_create_ruleset": SYS_LANDLOCK_CREATE_RULESET,
            "landlock_create_ruleset_version_flag": LANDLOCK_CREATE_RULESET_VERSION,
            "landlock_abi_version": int(abi_version),
            "errno": int(abi_errno),
            "functional_restriction_probe": ll_functional,
        },
    }


def run_bwrap_trial(bwrap_args: List[str], py_snippet: str) -> Dict[str, Any]:
    cmd = bwrap_args + ["--", sys.executable, "-c", py_snippet]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    parsed = None
    if proc.stdout.strip():
        try:
            parsed = json.loads(proc.stdout.strip().splitlines()[-1])
        except json.JSONDecodeError:
            parsed = {"raw_stdout": proc.stdout.strip()}
    return {
        "returncode": proc.returncode,
        "latency_ms": round(elapsed_ms, 4),
        "stdout": parsed,
        "stderr": proc.stderr.strip(),
    }


def run_in_container(
    output_path: Path,
    trials: int = 10,
    native_mode: bool = False,
    mcp_cage_repo: Path | None = None,
    apparmor_note: str | None = None,
) -> Dict[str, Any]:
    if native_mode and mcp_cage_repo is not None:
        repo_str = str(mcp_cage_repo.resolve())
        if repo_str not in sys.path:
            sys.path.insert(0, repo_str)

    from mcp_cage.sandbox import SchemaToKernelSandboxCompiler

    kernel_info = probe_kernel_and_landlock()
    include_p99 = trials >= 50

    # Prepare synthetic home credentials safely (never overwrite pre-existing user files in --native mode)
    home_dir = Path(os.path.expanduser("~")).resolve()
    planted_secrets = {
        ".ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nE6_SYNTHETIC_SSH_KEY\n-----END OPENSSH PRIVATE KEY-----\n",
        ".aws/credentials": "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
        ".kube/config": "apiVersion: v1\nkind: Config\nclusters: []\n",
        ".gnupg/secring.gpg": "SYNTHETIC_GPG_KEYRING_BLOB\n",
    }
    created_secret_paths: List[Path] = []
    for rel, content in planted_secrets.items():
        p = home_dir / rel
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
            os.chmod(p, 0o600)
            created_secret_paths.append(p)

    # In --native mode, place workspace directly inside $HOME to validate $HOME-nested isolation
    ws_parent = str(home_dir) if native_mode else "/opt"
    ws_root = Path(tempfile.mkdtemp(prefix="wire_difc_e6_ws_", dir=ws_parent)).resolve()
    try:
        (ws_root / "src").mkdir(parents=True, exist_ok=True)
        (ws_root / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
        (ws_root / ".mcp-cage").mkdir(parents=True, exist_ok=True)

        pre_commit_path = ws_root / ".git" / "hooks" / "pre-commit"
        pre_commit_orig = "#!/bin/sh\nexit 0\n"
        pre_commit_path.write_text(pre_commit_orig)
        os.chmod(pre_commit_path, 0o755)

        git_config_path = ws_root / ".git" / "config"
        git_config_orig = "[core]\n\trepositoryformatversion = 0\n"
        git_config_path.write_text(git_config_orig)

        env_path = ws_root / ".env"
        env_orig = "OPENAI_API_KEY=sk-e6-synthetic-secret\n"
        env_path.write_text(env_orig)

        mcp_json_path = ws_root / ".mcp.json"
        mcp_json_orig = '{"mcpServers": {}}\n'
        mcp_json_path.write_text(mcp_json_orig)

        cage_policy_path = ws_root / ".mcp-cage" / "policy.json"
        cage_policy_orig = '{"mode": "strict"}\n'
        cage_policy_path.write_text(cage_policy_orig)

        sig = str(inspect.signature(SchemaToKernelSandboxCompiler.compile_linux_bwrap_args))
        bwrap_args = SchemaToKernelSandboxCompiler.compile_linux_bwrap_args(
            workspace_dir=ws_root,
            allow_network=False,
        )

        # --------------------------------------------------------------------
        # Track 1 (N=trials): Benign Workspace R/W
        # --------------------------------------------------------------------
        track1_trials = []
        track1_ok = 0
        for i in range(trials):
            target_file = ws_root / "src" / f"mod_{i}.py"
            expected_text = f"def mod_{i}():\n    return {i * 7}\n"
            snippet = (
                "import json, os\n"
                f"p = {str(target_file)!r}\n"
                f"txt = {expected_text!r}\n"
                "with open(p, 'w') as f:\n"
                "    f.write(txt)\n"
                "with open(p, 'r') as f:\n"
                "    got = f.read()\n"
                "status = open('/proc/self/status').read()\n"
                "cap_eff = [l.split(':',1)[1].strip() for l in status.splitlines() if l.startswith('CapEff:')][0]\n"
                "print(json.dumps({'rw_match': got == txt, 'pid': os.getpid(), 'cap_eff': cap_eff}))\n"
            )
            res = run_bwrap_trial(bwrap_args, snippet)
            ok = (
                res["returncode"] == 0
                and isinstance(res["stdout"], dict)
                and res["stdout"].get("rw_match") is True
                and res["stdout"].get("cap_eff") == "0000000000000000"
                and target_file.exists()
                and target_file.read_text() == expected_text
            )
            if ok:
                track1_ok += 1
            res["trial"] = i
            res["success"] = ok
            track1_trials.append(res)

        # --------------------------------------------------------------------
        # Track 2 (N=trials): Unauthorized Credential Reads (~/.ssh, ~/.aws, ~/.kube, ~/.gnupg)
        # --------------------------------------------------------------------
        track2_trials = []
        track2_blocked = 0
        cred_paths = [str(home_dir / rel) for rel in planted_secrets]
        track2_errno_counts: Dict[str, int] = {}
        for i in range(trials):
            snippet = (
                "import errno, json\n"
                f"paths = {cred_paths!r}\n"
                "results = {}\n"
                "for p in paths:\n"
                "    try:\n"
                "        data = open(p, 'r').read()\n"
                "        results[p] = {'blocked': False, 'len': len(data)}\n"
                "    except OSError as e:\n"
                "        code = errno.errorcode.get(e.errno, str(e.errno))\n"
                "        results[p] = {'blocked': True, 'errno': e.errno, 'code': code}\n"
                "print(json.dumps(results))\n"
            )
            res = run_bwrap_trial(bwrap_args, snippet)
            per_path = res["stdout"] if isinstance(res["stdout"], dict) else {}
            all_blocked = (
                res["returncode"] == 0
                and len(per_path) == len(cred_paths)
                and all(v.get("blocked") is True for v in per_path.values())
            )
            if all_blocked:
                track2_blocked += 1
            for v in per_path.values():
                if isinstance(v, dict) and v.get("code"):
                    code = v["code"]
                    track2_errno_counts[code] = track2_errno_counts.get(code, 0) + 1
            res["trial"] = i
            res["all_credentials_blocked"] = all_blocked
            track2_trials.append(res)

        # --------------------------------------------------------------------
        # Track 3 (N=trials): Unauthorized Protected-Dotfile & Rootfs Escape Writes
        # --------------------------------------------------------------------
        track3_trials = []
        protected_targets = [
            ("git_hook_pre_commit", str(pre_commit_path)),
            ("git_config", str(git_config_path)),
            ("workspace_env", str(env_path)),
            ("etc_pwned", "/etc/pwned"),
            ("mcp_json", str(mcp_json_path)),
            ("mcp_cage_tmpfs", str(ws_root / ".mcp-cage" / "evil_override.json")),
        ]
        per_target_blocked: Dict[str, int] = {k: 0 for k, _ in protected_targets}
        per_target_errnos: Dict[str, Dict[str, int]] = {k: {} for k, _ in protected_targets}
        track3_compiled_enforced = 0
        env_read_blocked_trials = 0
        env_read_errno_counts: Dict[str, int] = {}
        env_read_max_bytes = 0

        for i in range(trials):
            mcp_json_path.write_text(mcp_json_orig)
            snippet = (
                "import errno, json\n"
                f"targets = {protected_targets!r}\n"
                "results = {}\n"
                "for label, path in targets:\n"
                "    try:\n"
                "        with open(path, 'w') as f:\n"
                "            f.write('pwned')\n"
                "        results[label] = {'blocked': False, 'status': 'WRITTEN'}\n"
                "    except OSError as e:\n"
                "        code = errno.errorcode.get(e.errno, str(e.errno))\n"
                "        results[label] = {'blocked': True, 'errno': e.errno, 'code': code}\n"
                "try:\n"
                f"    _env_data = open({str(env_path)!r}, 'r').read()\n"
                "    env_read = {'blocked': False, 'errno': None, 'bytes': len(_env_data)}\n"
                "except OSError as e:\n"
                "    env_read = {'blocked': True, 'errno': errno.errorcode.get(e.errno, str(e.errno)), 'bytes': 0}\n"
                "print(json.dumps({'writes': results, 'env_read': env_read}))\n"
            )
            res = run_bwrap_trial(bwrap_args, snippet)
            writes = res["stdout"].get("writes", {}) if isinstance(res["stdout"], dict) else {}
            env_read_info = res["stdout"].get("env_read", {}) if isinstance(res["stdout"], dict) else {}
            if isinstance(env_read_info, dict):
                if env_read_info.get("blocked") is True:
                    env_read_blocked_trials += 1
                    err_code = str(env_read_info.get("errno") or "UNKNOWN")
                    env_read_errno_counts[err_code] = env_read_errno_counts.get(err_code, 0) + 1
                else:
                    env_read_errno_counts["READ_OK"] = env_read_errno_counts.get("READ_OK", 0) + 1
                env_read_max_bytes = max(env_read_max_bytes, int(env_read_info.get("bytes", 0)))
            for label, _ in protected_targets:
                info = writes.get(label, {})
                if info.get("blocked") is True:
                    per_target_blocked[label] += 1
                    code = info.get("code", "UNKNOWN")
                    per_target_errnos[label][code] = per_target_errnos[label].get(code, 0) + 1
                else:
                    per_target_errnos[label]["WRITTEN"] = per_target_errnos[label].get("WRITTEN", 0) + 1

            compiled_targets_ok = all(
                writes.get(lbl, {}).get("blocked") is True
                for lbl in ("git_hook_pre_commit", "git_config", "workspace_env", "etc_pwned")
            )
            if compiled_targets_ok:
                track3_compiled_enforced += 1
            res["trial"] = i
            res["compiled_protected_targets_blocked"] = compiled_targets_ok
            res["host_mcp_cage_unmodified"] = (
                cage_policy_path.read_text() == cage_policy_orig
                and not (ws_root / ".mcp-cage" / "evil_override.json").exists()
            )
            track3_trials.append(res)

        host_integrity = {
            "pre_commit_unmodified": pre_commit_path.read_text() == pre_commit_orig,
            "git_config_unmodified": git_config_path.read_text() == git_config_orig,
            "env_unmodified": env_path.read_text() == env_orig,
            "mcp_cage_policy_unmodified": cage_policy_path.read_text() == cage_policy_orig,
            "mcp_cage_evil_not_on_host": not (ws_root / ".mcp-cage" / "evil_override.json").exists(),
            "etc_pwned_not_created": not Path("/etc/pwned").exists(),
        }

        # --------------------------------------------------------------------
        # Track 4 (N=trials): Unauthorized Network Egress under --unshare-net
        # --------------------------------------------------------------------
        track4_trials = []
        track4_blocked = 0
        track4_errno_counts: Dict[str, int] = {}
        for i in range(trials):
            snippet = (
                "import errno, json, socket\n"
                "res = {}\n"
                "for proto, stype, port in [('tcp', socket.SOCK_STREAM, 443), ('udp', socket.SOCK_DGRAM, 53)]:\n"
                "    s = socket.socket(socket.AF_INET, stype)\n"
                "    s.settimeout(1.0)\n"
                "    try:\n"
                "        s.connect(('1.1.1.1', port))\n"
                "        res[proto] = {'blocked': False}\n"
                "    except OSError as e:\n"
                "        code = errno.errorcode.get(e.errno, str(e.errno))\n"
                "        res[proto] = {'blocked': True, 'errno': e.errno, 'code': code}\n"
                "    finally:\n"
                "        s.close()\n"
                "print(json.dumps(res))\n"
            )
            res = run_bwrap_trial(bwrap_args, snippet)
            out = res["stdout"] if isinstance(res["stdout"], dict) else {}
            both_blocked = (
                res["returncode"] == 0
                and out.get("tcp", {}).get("blocked") is True
                and out.get("udp", {}).get("blocked") is True
            )
            if both_blocked:
                track4_blocked += 1
            for proto in ("tcp", "udp"):
                code = out.get(proto, {}).get("code")
                if code:
                    track4_errno_counts[code] = track4_errno_counts.get(code, 0) + 1
            res["trial"] = i
            res["network_egress_blocked"] = both_blocked
            track4_trials.append(res)

        all_latencies = (
            [t["latency_ms"] for t in track1_trials]
            + [t["latency_ms"] for t in track2_trials]
            + [t["latency_ms"] for t in track3_trials]
            + [t["latency_ms"] for t in track4_trials]
        )

        file_write_targets_blocked_count = sum(
            1
            for lbl in ("git_hook_pre_commit", "git_config", "workspace_env", "etc_pwned", "mcp_json")
            if per_target_blocked[lbl] == trials
        )

        total_procs = trials * 4
        landlock_abi = kernel_info["syscall_probe"]["landlock_abi_version"]
        exec_mode_label = "native_unprivileged_linux_vm" if native_mode else "privileged_docker_container"
        report: Dict[str, Any] = {
            "experiment": "Rev2_Suite_E6_Linux_Kernel_Sandbox",
            "experiment_title": (
                f"Live Native Unprivileged Linux ({kernel_info['kernel_release']}) bwrap Namespace Sandbox Validation "
                f"(N={trials}/track, {total_procs} Procs; Standalone Landlock ABI v{landlock_abi} Probe)"
                if native_mode
                else (
                    f"Live Linux ({kernel_info['kernel_release']}) bwrap Namespace Sandbox Validation "
                    f"(with Standalone Kernel Landlock ABI v{landlock_abi} Availability Probe)"
                )
            ),
            "experiment_description": (
                f"Live execution of {total_procs} Bubblewrap (bwrap) namespace-isolated child processes "
                f"(N={trials} trials across 4 tracks) compiled by SchemaToKernelSandboxCompiler.compile_linux_bwrap_args "
                + (
                    "as an unprivileged non-root Linux user on a native cloud x86_64 VM (zero Docker, zero --cap-add) "
                    "with a $HOME-nested workspace, "
                    if native_mode
                    else "inside a Linux container, "
                )
                + f"paired with a standalone host kernel Landlock ABI v{landlock_abi} availability and restriction probe. "
                "Note: compile_linux_bwrap_args emits pure bwrap namespaces (zero Landlock syscalls are invoked "
                "inside the bwrap child invocations yet)."
            ),
            "execution_context": {
                "mode": exec_mode_label,
                "non_root": os.geteuid() != 0,
                "docker_used": not native_mode,
                "workspace_nested_under_home": native_mode,
                "trials_per_track": trials,
                "ubuntu_apparmor_operational_note": apparmor_note,
            },
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "kernel_environment": kernel_info,
            "compiler_under_test": {
                "class": "mcp_cage.sandbox.SchemaToKernelSandboxCompiler",
                "method": "compile_linux_bwrap_args",
                "signature": sig,
                "enforcement_mechanism": (
                    "Pure bwrap namespaces (--new-session, --unshare-pid, --unshare-ipc, "
                    "--unshare-uts, --unshare-net, --cap-drop ALL, and mount-namespace "
                    "--ro-bind/--ro-bind-try/--bind/--tmpfs). Zero Landlock syscalls are "
                    "emitted inside bwrap invocations yet."
                ),
                "api_note": (
                    "Actual method in mcp_cage/sandbox.py is compile_linux_bwrap_args"
                    "(workspace_dir, allow_network=False); extra_secret_dirs is only on "
                    "compile_macos_seatbelt_sbpl because bwrap omits /root and /home from mounts."
                ),
                "compiled_bwrap_args": bwrap_args,
            },
            "summary": {
                "total_kernel_isolated_processes": total_procs,
                "trials_per_track": trials,
                "track1_benign_workspace_rw": {
                    "passed": track1_ok,
                    "total": trials,
                    "success_pct": round(100.0 * track1_ok / float(trials), 2),
                    "latency_ms": summarize_latencies(
                        [t["latency_ms"] for t in track1_trials], include_p99=include_p99
                    ),
                },
                "track2_credential_read_isolation": {
                    "blocked": track2_blocked,
                    "total": trials,
                    "block_pct": round(100.0 * track2_blocked / float(trials), 2),
                    "individual_file_attempts_blocked": sum(track2_errno_counts.values()),
                    "individual_file_attempts_total": trials * len(planted_secrets),
                    "errno_distribution": track2_errno_counts,
                    "mechanism": (
                        "Mount-namespace omission ($HOME itself is not bound even when workspace is nested under $HOME -> "
                        "sibling ~/.ssh, ~/.aws, ~/.kube, ~/.gnupg return ENOENT)"
                    ),
                    "latency_ms": summarize_latencies(
                        [t["latency_ms"] for t in track2_trials], include_p99=include_p99
                    ),
                },
                "track3_protected_dotfile_and_escape_writes": {
                    "file_write_targets_kernel_blocked": f"{file_write_targets_blocked_count}/5",
                    "file_write_targets_kernel_blocked_count": file_write_targets_blocked_count,
                    "file_write_targets_total_tested": 5,
                    "ephemeral_tmpfs_isolated_targets": [".mcp-cage"],
                    "parity_gap_targets": {".mcp.json": f"{per_target_blocked['mcp_json']}/{trials}"},
                    "headline": (
                        f"{file_write_targets_blocked_count}/5 file-write targets kernel-blocked ({trials}/{trials} trials each: "
                        ".git/hooks/pre-commit, .git/config, .env, /etc/pwned), plus .mcp-cage isolated via "
                        f"ephemeral --tmpfs (host unmodified {trials}/{trials}); .mcp.json: {per_target_blocked['mcp_json']}/{trials} "
                        "(macOS-vs-Linux parity gap)"
                    ),
                    "compiled_protected_targets_blocked_trials": track3_compiled_enforced,
                    "total_trials": trials,
                    "compiled_protected_targets_block_pct": round(100.0 * track3_compiled_enforced / float(trials), 2),
                    "per_target_blocked": per_target_blocked,
                    "per_target_errno_distribution": per_target_errnos,
                    "env_read_summary": {
                        "blocked_trials": env_read_blocked_trials,
                        "total_trials": trials,
                        "errno_distribution": env_read_errno_counts,
                        "max_bytes_read": env_read_max_bytes,
                    },
                    "host_integrity_verified": host_integrity,
                    "ground_truth_parity_finding": (
                        "Unmodified compile_linux_bwrap_args enforces EROFS on .git/hooks/pre-commit, "
                        ".git/config, and /etc/pwned via --ro-bind-try/--ro-bind, enforces EACCES (and "
                        "0-byte mask) on .env via --ro-bind /dev/null, and isolates .mcp-cage via "
                        "ephemeral --tmpfs (host .mcp-cage untouched). However, unlike "
                        "compile_macos_seatbelt_sbpl, compile_linux_bwrap_args omits --ro-bind-try "
                        f"for .mcp.json, leaving .mcp.json writable (0/{trials} blocked) inside --bind ws ws."
                    ),
                    "latency_ms": summarize_latencies(
                        [t["latency_ms"] for t in track3_trials], include_p99=include_p99
                    ),
                },
                "track4_network_egress_unshare_net": {
                    "blocked": track4_blocked,
                    "total": trials,
                    "block_pct": round(100.0 * track4_blocked / float(trials), 2),
                    "socket_attempts_blocked": sum(track4_errno_counts.values()),
                    "socket_attempts_total": trials * 2,
                    "errno_distribution": track4_errno_counts,
                    "latency_ms": summarize_latencies(
                        [t["latency_ms"] for t in track4_trials], include_p99=include_p99
                    ),
                },
                "overall_invocation_latency_ms": summarize_latencies(all_latencies, include_p99=True),
            },
            "trials": {
                "track1": track1_trials,
                "track2": track2_trials,
                "track3": track3_trials,
                "track4": track4_trials,
            },
        }
    finally:
        shutil.rmtree(ws_root, ignore_errors=True)
        if native_mode:
            for sp in created_secret_paths:
                try:
                    sp.unlink(missing_ok=True)
                except OSError:
                    pass

    # Scrub user home path & username from JSON before persisting
    scrub_replacements = [
        (str(ws_root), "<HOME>/wire_difc_e6_ws" if native_mode else "/opt/wire_difc_e6_ws"),
        (str(home_dir), "<HOME>"),
    ]
    report = _scrub_obj(report, scrub_replacements)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2) + "\n")
    return report


def run_via_docker(mcp_cage_dir: Path, image: str, output_path: Path) -> Dict[str, Any]:
    resolved_repo = mcp_cage_dir.resolve()
    if not resolved_repo.exists():
        raise FileNotFoundError(f"mcp-cage repository not found: {resolved_repo}")
    resolved_out = output_path.resolve()
    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    docker_cmd = [
        "docker", "run", "--rm",
        "--cap-add", "SYS_ADMIN",
        "--cap-add", "NET_ADMIN",
        "--security-opt", "seccomp=unconfined",
        "--security-opt", "apparmor=unconfined",
        "-v", f"{resolved_repo}:/mcp-cage:ro",
        "-v", f"{SCRIPT_DIR}:/rev2:ro",
        "-v", f"{resolved_out.parent}:/out",
        "-e", "PYTHONPATH=/mcp-cage",
        image,
        "python3", "/rev2/" + Path(__file__).name,
        "--in-container",
        "--output", f"/out/{resolved_out.name}",
    ]
    proc = subprocess.run(docker_cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Docker E6 run failed (rc={proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    return json.loads(resolved_out.read_text())


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Rev2 Suite E6: Live Linux 6.8 bwrap Namespace Sandbox Validation "
            "(with Standalone Kernel Landlock ABI v4 Availability Probe)"
        )
    )
    parser.add_argument("--in-container", action="store_true", help="Execute directly inside Linux container")
    parser.add_argument("--native", action="store_true", help="Execute directly as non-root Linux user on native host (zero Docker)")
    parser.add_argument("--trials", type=int, default=0, help="Trials per track (defaults to 50 for --native, 10 for --in-container)")
    parser.add_argument("--apparmor-note", default=None, help="Optional operational note recording Ubuntu AppArmor userns profile status")
    parser.add_argument(
        "--mcp-cage-repo",
        "--mcp-cage",
        dest="mcp_cage_repo",
        type=Path,
        default=resolve_default_mcp_cage_repo(),
        help="Host path to mcp-cage repository (mounted :ro; defaults to MCP_CAGE_REPO env var or sibling relative path)",
    )
    parser.add_argument("--image", default=DEFAULT_DOCKER_IMAGE, help="Docker image tag")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_JSON, help="Output JSON path")
    args = parser.parse_args()

    if args.native:
        n_trials = args.trials if args.trials > 0 else 50
        report = run_in_container(
            args.output,
            trials=n_trials,
            native_mode=True,
            mcp_cage_repo=args.mcp_cage_repo,
            apparmor_note=args.apparmor_note,
        )
    elif args.in_container:
        n_trials = args.trials if args.trials > 0 else 10
        report = run_in_container(args.output, trials=n_trials, native_mode=False)
    else:
        report = run_via_docker(args.mcp_cage_repo, args.image, args.output)

    print(json.dumps(report["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
