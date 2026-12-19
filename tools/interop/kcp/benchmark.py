#!/usr/bin/env python3
"""Pinned, alternating real-UDP KCP / encrypted QUIC application comparison."""
import argparse
import hashlib
import importlib.util
import heapq
import json
import os
from pathlib import Path
import platform
import random
import select
import signal
import socket
import statistics
import subprocess
import threading
import time

PROTOCOLS = ["kcp", "kcp_fast", "kcp_turbo", "quic"]
_spec = importlib.util.spec_from_file_location('kcp_fec_policy', Path(__file__).parent / 'protection/policy.py')
fec_policy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fec_policy)


class Relay(threading.Thread):
    """Single socket preserves peer identity, with seeded loss in each direction."""
    def __init__(self, client_port, server_port, delay_ms, loss, seed, cpu, bandwidth=0, queue_bytes=0, burst_every=0, burst_length=0, reorder_ms=0, shared_bandwidth=False):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.client_port, self.server_port = client_port, server_port
        self.delay = delay_ms / 1000
        self.loss, self.cpu = loss, cpu
        self.rng = [random.Random(seed), random.Random(seed + 1)]
        self.stop_event = threading.Event()
        self.counts = [0, 0]
        self.dropped = [0, 0]
        self.error = None
        self.bandwidth = bandwidth
        self.queue_limit = queue_bytes
        self.burst_every, self.burst_length = burst_every, burst_length
        self.burst_phase = seed % burst_every if burst_every else 0
        self.reorder = reorder_ms / 1000
        self.shared_bandwidth = shared_bandwidth
        self.queued = [0, 0]
        self.peak_queued = 0
        self.queue_dropped = [0, 0]
        self.burst_dropped = [0, 0]

    def run(self):
        try:
            os.sched_setaffinity(0, {self.cpu})
            pending, serial = [], 0
            departures = [0.0, 0.0]
            while not self.stop_event.is_set():
                now = time.monotonic()
                while pending and pending[0][0] <= now:
                    _, _, data, port, direction = heapq.heappop(pending)
                    self.sock.sendto(data, ("127.0.0.1", port))
                    self.queued[direction] -= len(data)
                wait = min(0.01, max(0, pending[0][0] - now)) if pending else 0.01
                if not select.select([self.sock], [], [], wait)[0]:
                    continue
                data, source = self.sock.recvfrom(65535)
                if source[1] not in (self.client_port, self.server_port):
                    raise RuntimeError(f"unexpected UDP source {source}")
                direction = int(source[1] == self.server_port)
                self.counts[direction] += 1
                burst = self.burst_every and (self.counts[direction] + self.burst_phase) % self.burst_every < self.burst_length
                if burst:
                    self.dropped[direction] += 1
                    self.burst_dropped[direction] += 1
                    continue
                if self.rng[direction].random() < self.loss:
                    self.dropped[direction] += 1
                    continue
                port = self.client_port if direction else self.server_port
                if self.queue_limit and sum(self.queued) + len(data) > self.queue_limit:
                    self.dropped[direction] += 1
                    self.queue_dropped[direction] += 1
                    continue
                now = time.monotonic()
                when = now
                if self.bandwidth:
                    lane = 0 if self.shared_bandwidth else direction
                    when = max(now, departures[lane]) + len(data) / self.bandwidth
                    departures[lane] = when
                when += self.delay
                if self.reorder:
                    when += self.rng[direction].random() * self.reorder
                self.queued[direction] += len(data)
                self.peak_queued = max(self.peak_queued, sum(self.queued))
                serial += 1
                heapq.heappush(pending, (when, serial, data, port, direction))
        except Exception as exc:
            self.error = str(exc)

    def close(self):
        self.stop_event.set()
        if self.ident is not None:
            self.join(timeout=2)
        self.sock.close()
        if self.error:
            raise RuntimeError(self.error)


def reserve_ports():
    sockets = []
    try:
        for _ in range(2):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sockets.append(sock)
            sock.bind(("127.0.0.1", 0))
        return sockets
    except BaseException:
        for sock in sockets:
            sock.close()
        raise


def free_ports():
    sockets = reserve_ports()
    try:
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def wait_child(process, deadline):
    while True:
        pid, status, usage = os.wait4(process.pid, os.WNOHANG)
        if pid:
            process.returncode = os.waitstatus_to_exitcode(status)
            return {"exit_code": process.returncode, "user_s": usage.ru_utime,
                    "system_s": usage.ru_stime, "max_rss_kib": usage.ru_maxrss}
        if time.monotonic() >= deadline:
            try:
                os.kill(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status, _ = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
            raise TimeoutError(f"benchmark process {process.pid} exceeded deadline")
        time.sleep(0.01)


def record(path):
    lines = path.read_text().splitlines()
    records = [json.loads(line) for line in lines if line.startswith('{"protocol":')]
    if len(records) != 1:
        raise RuntimeError(f"missing or duplicate result in {path}: {lines[-8:]}")
    return records[0]


def write_rate_record(path):
    configs = [json.loads(line)["write_rate"] for line in path.read_text().splitlines()
               if line.startswith('{"write_rate":')]
    if len(configs) > 1:
        raise RuntimeError(f"duplicate write rate configuration in {path}")
    return configs[0] if configs else None


def expected_checksum(mode, iterations, payload, total, warmup):
    block = bytes((i * 17 + 3) & 255 for i in range(payload))
    if mode == "oob":
        checksum = 0
        for index in range(iterations):
            current = index.to_bytes(8, "little") + block[8:] if payload >= 8 else block
            checksum += sum(current)
        return checksum
    if mode == "echo":
        return sum(sum(i.to_bytes(8, "little") + block[8:]) if payload >= 8 else sum(block) for i in range(warmup, warmup + iterations))
    checksum = 0
    for offset in range(0, total, payload):
        current = offset.to_bytes(8, "little") + block[8:] if payload >= 8 else block
        checksum += sum(current[:min(payload, total - offset)])
    return checksum


def trial(binary, output, condition, mode, payload, total, iterations, warmup, pair, protocol, cpus, resource_collector=None, native_fec_policy=None, require_fec_policy=False):
    reservations = dict(zip(('client', 'server'), reserve_ports()))
    client_port, server_port = (reservations[role].getsockname()[1] for role in ('client', 'server'))
    relay = None
    name = f"{condition}-{mode}-{payload}-r{pair}-{protocol}"
    common = [mode, str(iterations), str(warmup), str(payload), str(total)]
    logs = {role: output / f"{name}-{role}.log" for role in ("server", "client")}
    handles, processes, resources = {}, {}, {}
    try:
        if condition != "loopback":
            conditions = {
                "rtt20": {}, "rtt20_loss1": {"loss": 0.01},
                "rtt20_rate10": {"bandwidth": 1250000, "queue_bytes": 81920, "shared_bandwidth": True},
                "rtt20_burst3": {"burst_every": 100, "burst_length": 3},
                "rtt20_reorder5": {"reorder_ms": 5},
            }
            profile = conditions[condition].copy()
            loss = profile.pop("loss", 0)
            relay = Relay(client_port, server_port, 10, loss, 7300 + pair, cpus[2], **profile)
            relay.start()
        for role, own, peer, cpu in [("server", server_port, client_port, cpus[1]), ("client", client_port, server_port, cpus[0])]:
            handles[role] = logs[role].open("w")
            args = ["taskset", "-c", str(cpu), str(binary), role, protocol, str(own), str(relay.port if relay else peer)] + common
            # Keep both ports protected during relay allocation and release
            # each reservation immediately before that peer binds its port.
            reservations[role].close()
            environment = fec_policy.environment(os.environ, native_fec_policy, protocol.startswith('native') and 'fec' in protocol)
            processes[role] = subprocess.Popen(args, stdout=handles[role], stderr=subprocess.STDOUT, env=environment)
            if role == "server":
                # Startup stays outside the measured READY and workload phase.
                time.sleep(0.1)
        deadline = time.monotonic() + 120
        if resource_collector is not None:
            resources = resource_collector(processes, binary, deadline)
        for role in ("client", "server"):
            if resource_collector is None:
                resources[role] = wait_child(processes[role], deadline)
            if resources[role]["exit_code"]:
                raise RuntimeError(f"{name} {role} failed: {logs[role].read_text()[-3000:]}")
    finally:
        for reservation in reservations.values():
            reservation.close()
        for process in processes.values():
            if process.returncode is None:
                # Popen.kill() first polls/reaps an already exited child; a
                # following wait4 then masks the original peer error with
                # ECHILD. Keep this cleanup independent of Popen's reaper.
                try:
                    os.kill(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    _, status, _ = os.wait4(process.pid, 0)
                    process.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    process.returncode = -9
        for handle in handles.values():
            handle.close()
        if relay:
            relay.close()
    records = {role: record(path) for role, path in logs.items()}
    policies = {role: fec_policy.record(path, required=require_fec_policy and protocol.startswith('native')) for role, path in logs.items()}
    for policy in policies.values():
        fec_policy.validate(policy, native_fec_policy, 'fec' in protocol, 1, native=protocol.startswith('native'), required=require_fec_policy)
    expected = expected_checksum(mode, iterations, payload, total, warmup)
    for role, result in records.items():
        if (result["protocol"], result["role"], result["mode"], result["iterations"], result["warmup"], result["payload_bytes"], result["total_bytes"], result["checksum"]) != (
                protocol, role, mode, iterations, warmup, payload, total if mode == "bulk" else iterations * payload, expected):
            raise RuntimeError(f"invalid result identity or checksum: {result}")
        if result["sent_bytes"] <= 0 or result["received_bytes"] <= 0:
            raise RuntimeError("missing UDP traffic")
    client = records["client"]
    if client["elapsed_ns"] <= 0 or (mode == "echo" and (client["p50_ns"] <= 0 or client["p99_ns"] < client["p50_ns"])):
        raise RuntimeError("invalid timing")
    result = {"condition": condition, "pair": pair, "protocol": protocol, "mode": mode, "payload": payload,
            "records": records, "resources": resources,
            "write_rate_configs": {role: write_rate_record(path) for role, path in logs.items()},
            "ports": {"client": client_port, "server": server_port, "relay": None if not relay else relay.port},
            "relay": None if not relay else {"seen": relay.counts, "dropped": relay.dropped, "queue_dropped": relay.queue_dropped,
                         "burst_dropped": relay.burst_dropped, "peak_queued_bytes": relay.peak_queued,
                         "bandwidth_bytes_s": relay.bandwidth, "queue_limit_bytes": relay.queue_limit,
                         "burst_every": relay.burst_every, "burst_length": relay.burst_length, "burst_phase": relay.burst_phase,
                         "reorder_ms": relay.reorder * 1000, "shared_bandwidth": relay.shared_bandwidth},
            "throughput_mib_s": total * 1e9 / client["elapsed_ns"] / 1048576 if mode == "bulk" else None}
    if require_fec_policy or native_fec_policy is not None or any(policy is not None for policy in policies.values()):
        result['fec_policies'] = policies
    return result


def summarize(trials):
    rows = []
    keys = sorted({(t["condition"], t["mode"], t["payload"]) for t in trials})
    for condition, mode, payload in keys:
        group = [t for t in trials if (t["condition"], t["mode"], t["payload"]) == (condition, mode, payload)]
        quic = {t["pair"]: t for t in group if t["protocol"] == "quic"}
        for protocol in PROTOCOLS:
            selected = [t for t in group if t["protocol"] == protocol]
            if not selected:
                continue
            metric = lambda t: t["throughput_mib_s"] if mode == "bulk" else t["records"]["client"]["p50_ns"] / 1e6
            ratios = [metric(t) / metric(quic[t["pair"]]) for t in selected]
            better = lambda r: r > 1 if mode == "bulk" else r < 1
            wire = [sum(r["sent_bytes"] for r in t["records"].values()) / t["records"]["client"]["total_bytes"] for t in selected]
            rows.append({"condition": condition, "mode": mode, "payload": payload, "protocol": protocol,
                         "samples": len(selected), "median": statistics.median(map(metric, selected)),
                         "p99_ms": statistics.median(t["records"]["client"]["p99_ns"] / 1e6 for t in selected) if mode == "echo" else None,
                         "median_ratio_to_quic": statistics.median(ratios), "wins_vs_quic": sum(map(better, ratios)),
                         "ratio_min": min(ratios), "ratio_max": max(ratios), "wire_bytes_per_application_byte": statistics.median(wire)})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--output", type=Path, default=Path("zig-out/kcp-quic-benchmark"))
    parser.add_argument("--pairs", type=int, default=8)
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--conditions", nargs="+", choices=["loopback", "rtt20", "rtt20_loss1"], default=["loopback", "rtt20", "rtt20_loss1"])
    args = parser.parse_args()
    if args.pairs < 1 or args.pairs > 64:
        parser.error("pairs must be 1..64")
    cpus = sorted(os.sched_getaffinity(0))[-3:]
    if len(cpus) < 3:
        parser.error("three allowed CPUs required")
    args.output.mkdir(parents=True, exist_ok=True)
    binary = args.binary.resolve()
    result = {"schema": 1, "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
              "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "benchmark_sources": {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path("tools/interop/kcp/transport.zig"), Path("tools/interop/kcp/bench_peer.zig"), Path("tools/interop/kcp/benchmark.py")]}, "host": platform.platform(),
              "cpus": {"client": cpus[0], "server": cpus[1], "relay": cpus[2]}, "load_before": os.getloadavg(),
              "mtu": 1280, "receive_window_bytes": 321536, "setup_timed": False, "quic_encryption": "AES-128-GCM with test-only pre-established directional keys",
              "kcp_config": {"kcp": "100ms, nodelay=0, fast_resend=0, congestion enabled", "kcp_fast": "10ms, nodelay=1, fast_resend=2, congestion enabled", "kcp_turbo": "10ms, nodelay=1, fast_resend=2, congestion disabled"},
              "quick": args.quick, "trials": []}
    for condition in args.conditions:
        workloads = [("echo", 64), ("echo", 1024), ("bulk", 32768)] if condition == "loopback" else [("echo", 64), ("bulk", 32768)]
        iterations = (8 if args.quick else 300) if condition == "loopback" else (8 if args.quick else 60)
        warmup = 2 if args.quick else (30 if condition == "loopback" else 5)
        total = 65536 if args.quick else (4 * 1048576 if condition == "loopback" else 524288)
        for mode, payload in workloads:
            for pair in range(1, args.pairs + 1):
                order = PROTOCOLS if pair % 2 else list(reversed(PROTOCOLS))
                for protocol in order:
                    print(f"RUN {condition} {mode} payload={payload} pair={pair} {protocol}", flush=True)
                    trial_result = trial(binary, args.output, condition, mode, payload, total, iterations if mode == "echo" else 1, warmup if mode == "echo" else 0, pair, protocol, cpus)
                    result["trials"].append(trial_result)
                    (args.output / "results.partial.json").write_text(json.dumps(result, indent=2) + "\n")
                    client = trial_result["records"]["client"]
                    value = trial_result["throughput_mib_s"] if mode == "bulk" else client["p50_ns"] / 1e6
                    print(f"PASS {protocol} {value:.4f} {'MiB/s' if mode == 'bulk' else 'ms'} checksum={client['checksum']}", flush=True)
    result["load_after"] = os.getloadavg()
    result["summary"] = summarize(result["trials"])
    (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    (args.output / "results.partial.json").unlink(missing_ok=True)
    print(json.dumps(result["summary"], indent=2), flush=True)


if __name__ == "__main__":
    main()
