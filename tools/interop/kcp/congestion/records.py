"""Strict startup-policy requests and actual native peer receipts."""
import json

DEFAULT = {"initial_window": 1, "slow_start_threshold": 2}
ENVIRONMENT = ("NETZ_KCP_INITIAL_CWND", "NETZ_KCP_INITIAL_SSTHRESH")


def requested(value):
    if value is None:
        return None
    if len(value) != 2 or any(type(v) is not int for v in value):
        raise ValueError("startup requires two integer segment counts")
    window, threshold = value
    if not 1 <= window <= 256 or not 2 <= threshold <= 65535:
        raise ValueError("startup exceeds the configured window or u16 threshold")
    return dict(initial_window=window, slow_start_threshold=threshold)


def record(path, count=1):
    entries = [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]
    found = [v for v in entries if "congestion_startup" in v]
    if not found:
        return None
    if len(found) != 1 or set(found[0]) != {"congestion_startup"}:
        raise ValueError("startup receipt must occur exactly once")
    value = found[0]["congestion_startup"]
    if set(value) != {*DEFAULT, "verified_connections"} or any(type(v) is not int for v in value.values()):
        raise ValueError("malformed startup receipt")
    requested([value["initial_window"], value["slow_start_threshold"]])
    if value["verified_connections"] != count:
        raise ValueError("startup verified connection count differs")
    return value


def validate(value, policy, native, count=1):
    if not native:
        if value is not None:
            raise ValueError("unexpected startup receipt from stock Go")
        return
    # Older frozen native images do not report this optional feature.
    if value is None and policy is None:
        return
    if value != {**(policy or DEFAULT), "verified_connections": count}:
        raise ValueError("actual native startup differs from the explicit request")


def peer_records(directory, trial, policy, count=1):
    name = f"{trial['condition']}-{trial['mode']}-{trial['payload']}-r{trial['pair']}-{trial['protocol']}"
    values = {role: record(directory / f"{name}-{role}.log", count) for role in ("client", "server")}
    for value in values.values():
        validate(value, policy, trial["implementation"] == "netz", count)
    return values
