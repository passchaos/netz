"""Report paired uncertainty and retain every workload/resource outcome."""
import json
from pathlib import Path
import random
import statistics

HERE = Path(__file__).resolve().parent


def metrics(trial):
    client = trial["records"]["client"]
    values = {
        "cpu_s": sum(r["user_s"] + r["system_s"] for r in trial["resources"].values()),
        "rss_kib": sum(r["max_rss_kib"] for r in trial["resources"].values()),
        "wire_bytes_per_application_byte": sum(r["sent_bytes"] for r in trial["records"].values()) / client["total_bytes"],
    }
    if trial["mode"] == "bulk":
        values["throughput_mib_s"] = trial["throughput_mib_s"]
    else:
        values.update(p50_ms=client["p50_ns"] / 1e6, p99_ms=client["p99_ns"] / 1e6)
    return values


def summarize(trials):
    rows = []
    keys = sorted({(t["condition"], t["mode"], t["payload"], t["protocol"])
                   for t in trials if t["protocol"] != "quic"})
    for condition, mode, payload, protocol in keys:
        selected = {t["pair"]: metrics(t) for t in trials if
                    (t["condition"], t["mode"], t["payload"], t["protocol"]) ==
                    (condition, mode, payload, protocol)}
        reference = {t["pair"]: metrics(t) for t in trials if
                     (t["condition"], t["mode"], t["payload"], t["protocol"]) ==
                     (condition, mode, payload, "quic")}
        if set(selected) != set(reference) or len(selected) != 8:
            raise ValueError("complete eight-pair statistics required")
        report = {}
        for name in selected[1]:
            ratios = [(selected[p][name] / reference[p][name] if name == "throughput_mib_s"
                       else reference[p][name] / selected[p][name]) for p in range(1, 9)]
            rng = random.Random(93173)
            bootstrap = sorted(statistics.median(rng.choices(ratios, k=8)) for _ in range(5000))
            ci = [bootstrap[124], bootstrap[4874]]
            report[name] = {
                "kcp_median": statistics.median(v[name] for v in selected.values()),
                "quic_median": statistics.median(v[name] for v in reference.values()),
                "paired_speedup": statistics.median(ratios), "ci95": ci,
                "wins": sum(r > 1 for r in ratios), "pairs": 8,
                "outcome": "win" if ci[0] > 1 else "loss" if ci[1] < 1 else "crossing",
                "paired_ratios": ratios,
            }
        rows.append(dict(condition=condition, mode=mode, payload=payload,
                         protocol=protocol, metrics=report))
    return {"ratio_direction": "greater than one favors KCP for every metric",
            "method": "5000 seeded paired bootstrap medians; percentile 95 percent interval",
            "scope": "latency/bulk exclude setup; UDP traffic and getrusage CPU/RSS include startup and warmup",
            "rss_limit": "getrusage child peak RSS can include inherited controller memory; interpret as full-process observations",
            "rows": rows}


if __name__ == "__main__":
    report = summarize(json.loads((HERE / "results.json").read_text())["trials"])
    (HERE / "paired-statistics.json").write_text(json.dumps(report, indent=2) + "\n")
    print("Retained", len(report["rows"]), "paired workload outcomes")
