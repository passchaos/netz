#!/usr/bin/env python3
"""Check complete KCP/QUIC matrices against their original peer logs."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess


def check(path, binary, min_pairs, source_revision=None):
    result = json.loads(path.read_text())
    protocols = {"kcp", "kcp_fast", "kcp_turbo", "quic"}
    assert result["schema"] == 1 and result["mtu"] == 1280
    assert result["receive_window_bytes"] == 321536 and result["setup_timed"] is False
    assert len(set(result["cpus"].values())) == 3
    if min_pairs >= 8:
        assert result["quick"] is False, "smoke results cannot establish performance"
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == result["binary_sha256"]
    for name, digest in result["benchmark_sources"].items():
        contents = subprocess.check_output(["git", "show", f"{source_revision}:{name}"]) if source_revision else Path(name).read_bytes()
        assert hashlib.sha256(contents).hexdigest() == digest, f"source changed: {name}"
    groups, identities = {}, set()
    losses = {"rtt20": [0, 0], "rtt20_loss1": [0, 0]}
    for trial in result["trials"]:
        condition, mode, payload, pair, protocol = (trial[k] for k in ["condition", "mode", "payload", "pair", "protocol"])
        assert protocol in protocols
        identity = (condition, mode, payload, pair, protocol)
        assert identity not in identities, f"duplicate trial {identity}"
        identities.add(identity)
        groups.setdefault((condition, mode, payload), {}).setdefault(protocol, {})[pair] = trial
        for role in ["client", "server"]:
            log = path.parent / f"{condition}-{mode}-{payload}-r{pair}-{protocol}-{role}.log"
            original = [json.loads(line) for line in log.read_text().splitlines() if line.startswith('{"protocol":')]
            assert original == [trial["records"][role]], f"log/result mismatch: {log}"
            assert trial["resources"][role]["exit_code"] == 0
            assert trial["resources"][role]["max_rss_kib"] > 0
        client, server = trial["records"]["client"], trial["records"]["server"]
        assert client["checksum"] == server["checksum"] and client["total_bytes"] == server["total_bytes"]
        # Rebuild the application's numbered payload independently of the driver.
        expected = 0
        count = client["iterations"] if mode == "echo" else (client["total_bytes"] + payload - 1) // payload
        for index in range(count):
            position = index + client["warmup"] if mode == "echo" else index * payload
            length = payload if mode == "echo" else min(payload, client["total_bytes"] - position)
            header = position.to_bytes(8, "little")
            expected += sum(header[i] if i < 8 else (i * 17 + 3) % 256 for i in range(length))
        assert client["checksum"] == expected, f"incorrect payload checksum: {identity}"
        assert client["elapsed_ns"] > 0
        if mode == "echo":
            assert 0 < client["p50_ns"] <= client["p99_ns"]
        else:
            measured = client["total_bytes"] * 1e9 / client["elapsed_ns"] / 1048576
            assert abs(trial["throughput_mib_s"] - measured) < 1e-9
        relay = trial["relay"]
        if condition == "loopback":
            assert relay is None
        else:
            assert relay is not None
            for seen, dropped in zip(relay["seen"], relay["dropped"]):
                assert 0 <= dropped <= seen and seen > 0
            if condition == "rtt20":
                assert sum(relay["dropped"]) == 0
            losses[condition][0] += sum(relay["seen"])
            losses[condition][1] += sum(relay["dropped"])
    assert groups, "empty matrix"
    for key, grouped in groups.items():
        assert set(grouped) == protocols, f"missing protocol: {key}"
        pairs = set(grouped["quic"])
        assert pairs == set(range(1, len(pairs) + 1)) and len(pairs) >= min_pairs
        assert all(set(trials) == pairs for trials in grouped.values()), f"unpaired samples: {key}"
    summary_keys = set()
    for row in result["summary"]:
        key = (row["condition"], row["mode"], row["payload"])
        grouped = groups[key]
        unique = (*key, row["protocol"])
        assert unique not in summary_keys
        summary_keys.add(unique)
        selected = grouped[row["protocol"]]
        metric = lambda t: t["throughput_mib_s"] if row["mode"] == "bulk" else t["records"]["client"]["p50_ns"] / 1e6
        ratios = [metric(trial) / metric(grouped["quic"][pair]) for pair, trial in selected.items()]
        assert row["samples"] == len(selected)
        assert abs(row["median"] - statistics.median(map(metric, selected.values()))) < 1e-9
        assert abs(row["median_ratio_to_quic"] - statistics.median(ratios)) < 1e-9
        assert row["wins_vs_quic"] == sum(r > 1 if row["mode"] == "bulk" else r < 1 for r in ratios)
    assert len(summary_keys) == len(groups) * 4, "missing summary row"
    if any(key[0] == "rtt20_loss1" for key in groups) and min_pairs >= 8:
        assert losses["rtt20_loss1"][1] > 0, "no actual packet loss occurred"
    return {"verified_trials": len(identities), "verified_rows": len(summary_keys),
            "minimum_pairs": min(len(g["quic"]) for g in groups.values()),
            "binary_sha256": result["binary_sha256"], "losses": losses}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--min-pairs", type=int, default=8)
    parser.add_argument("--source-revision", help="Verify historical benchmark sources from this Git revision")
    args = parser.parse_args()
    print(json.dumps(check(args.results, args.binary, args.min_pairs, args.source_revision), indent=2))


if __name__ == "__main__":
    main()
