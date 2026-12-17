"""Verify every completed raw peer record and lossless perf archive."""
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).parent
spec = importlib.util.spec_from_file_location("udp", Path("tools/interop/kcp/benchmark.py"))
udp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(udp)
transfers, logs = 0, 0
for path in sorted(ROOT.glob("*/results.json")):
    value = json.loads(path.read_text())
    assert not value["failures"]
    for trial in value["trials"]:
        if "count" in trial:
            name = f"n{trial['count']}-p{trial['payload']}-fec{int(trial['fec'])}-r{trial['pair']}-{trial['version']}"
            directory = path.parent / trial["build"] if "build" in trial else path.parent
        else:
            name = f"{trial['condition']}-{trial['mode']}-{trial['payload']}-r{trial['pair']}-{trial['protocol']}"
            label = trial.get("build", trial.get("version"))
            directory = path.parent / label if label is not None else path.parent
        for role in ["client", "server"]:
            raw = directory / f"{name}-{role}.log"
            assert udp.record(raw) == trial["records"][role], raw
            assert trial["resources"][role]["exit_code"] == 0
            logs += 1
        transfers += 1
assert transfers == 2416 and logs == 4832
archives = []
for prefix in ["", "fields-", "due-"]:
    value = json.loads((ROOT / (prefix + "profile-receipts.json")).read_text())
    assert not value["failures"] and len(value["trials"]) == 8
    for trial in value["trials"]:
        directory = ROOT / f"{prefix}profile-{trial['protocol']}-{trial['variant']}-{trial['pair']}"
        for role in ["client", "server"]:
            assert udp.record(directory / (role + ".log")) == trial["records"][role]
            raw = gzip.decompress((directory / (role + ".perf.data.gz")).read_bytes())
            expected = trial["raw_perf_sha256"][role]
            assert hashlib.sha256(raw).hexdigest() == expected
            working = directory / (role + ".data")
            if working.exists():
                assert hashlib.sha256(working.read_bytes()).hexdigest() == expected
            archives.append({"path": str(directory / (role + ".perf.data.gz")),
                             "raw_sha256": expected, "raw_bytes": len(raw)})
assert len(archives) == 48
result = {"source": Path(__file__).read_text(), "completed_uninstrumented_transfers": transfers,
          "raw_completed_peer_logs": logs, "profile_transfers": 24,
          "lossless_raw_perf_archives": archives, "all_records_and_archives_match": True}
with (ROOT / "raw-audit.json").open("x") as output:
    output.write(json.dumps(result, indent=2) + "\n")
print("PASS", transfers, "transfers,", logs, "raw logs and", len(archives), "lossless perf archives")
