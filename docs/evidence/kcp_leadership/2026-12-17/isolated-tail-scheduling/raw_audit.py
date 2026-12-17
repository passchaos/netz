"""Verify every completed raw peer log matches its recorded trial."""
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).parent
REPO = next(p for p in Path(__file__).resolve().parents if (p / "build.zig").exists())
spec = importlib.util.spec_from_file_location("udp", REPO / "tools/interop/kcp/benchmark.py")
udp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(udp)
transfers, logs = 0, 0
by_stage = {}
for path in sorted(ROOT.glob("*/results.json")):
    value = json.loads(path.read_text())
    assert not value["failures"], path
    stage = path.parent.name
    for trial in value["trials"]:
        if "count" in trial:
            name = f"n{trial['count']}-p{trial['payload']}-fec{int(trial['fec'])}-r{trial['pair']}-{trial['version']}"
            directory = path.parent / trial["build"] if "build" in trial else path.parent
        else:
            name = f"{trial['condition']}-{trial['mode']}-{trial['payload']}-r{trial['pair']}-{trial['protocol']}"
            if "build" in trial:
                directory = path.parent / trial["build"]
            elif "version" in trial and (path.parent / trial["version"]).is_dir():
                directory = path.parent / trial["version"]
            else:
                directory = path.parent
        for role in ["client", "server"]:
            raw = directory / f"{name}-{role}.log"
            assert udp.record(raw) == trial["records"][role], raw
            assert trial["resources"][role]["exit_code"] == 0, raw
            logs += 1
        transfers += 1
        by_stage[stage] = by_stage.get(stage, 0) + 1
# Fixed binary manifests must match the frozen files.
binaries = {}
for name in ["netz-kcp-direct-wait-production", "netz-kcp-direct-wait-scaling",
             "netz-kcp-transmission-due-production", "netz-kcp-transmission-due-scaling"]:
    path = REPO / "zig-out/bin" / name
    manifest = json.loads(path.with_suffix(".manifest.json").read_text())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert manifest["binary_sha256"] == digest, name
    binaries[name] = digest
result = {"source": Path(__file__).read_text(),
          "completed_transfers": transfers, "raw_completed_peer_logs": logs,
          "transfers_by_stage": by_stage, "fixed_binary_sha256": binaries,
          "all_records_match": True}
with (ROOT / "raw-audit.json").open("x") as output:
    output.write(json.dumps(result, indent=2) + "\n")
print("PASS", transfers, "transfers,", logs, "raw logs;", by_stage)
