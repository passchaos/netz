#!/usr/bin/env python3
"""Report paired service/resource intervals for fixed native queue trials."""
import argparse
import json
from pathlib import Path
import random
import statistics


def interval(values):
    rng = random.Random(93173)
    samples = sorted(statistics.median(rng.choices(values, k=len(values)))
                     for _ in range(5000))
    return {"median": statistics.median(values), "ci95": [samples[124], samples[4874]],
            "above_parity": sum(value > 1 for value in values)}


def group(trial, scaling):
    if scaling:
        return tuple(trial[key] for key in ("count", "payload", "fec", "version"))
    return (trial["protocol"],)


def metrics(trial, scaling):
    peers = [trial["records"][role] for role in ("client", "server")]
    resources = [trial["resources"][role] for role in ("client", "server")]
    result = {
        "throughput": trial["aggregate_mib_s" if scaling else "throughput_mib_s"],
        "cpu": sum(r["user_s"] + r["system_s"] for r in resources),
        "rss": sum(r.get("process_peak_rss_kib", r["max_rss_kib"])
                   for r in resources),
        "wire": sum(r["sent_bytes"] for r in peers),
    }
    if scaling:
        result["p99"] = trial["records"]["client"]["p99_ns"]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("--scaling", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = json.loads(args.results.read_text())
    assert not data["failures"]
    rows = []
    for key in sorted({group(t, args.scaling) for t in data["trials"]}):
        records = {label: {t["pair"]: t for t in data["trials"]
                           if group(t, args.scaling) == key and
                           t["build" if args.scaling else "version"] == label}
                   for label in ("baseline", "candidate")}
        pairs = sorted(records["baseline"].keys() & records["candidate"].keys())
        assert len(pairs) == data["pairs"] >= 8
        values = {label: {p: metrics(records[label][p], args.scaling) for p in pairs}
                  for label in records}
        row = {"key": key, "pairs": len(pairs)}
        for name in values["baseline"][pairs[0]]:
            ratios = [values["candidate"][p][name] / values["baseline"][p][name]
                      for p in pairs]
            row[name] = interval(ratios)
        rows.append(row)
    result = {"result": str(args.results), "scaling": args.scaling, "rows": rows}
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    for row in rows:
        print(row["key"], {name: value for name, value in row.items()
                           if isinstance(value, dict)})


if __name__ == "__main__":
    main()
