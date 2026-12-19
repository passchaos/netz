"""Explicit pacing environments and actual native connection policy receipts."""
import json

ENVIRONMENT = ('NETZ_KCP_PACING', 'NETZ_KCP_PACING_RATE')


def validate_rate(rate):
    if rate is not None and (type(rate) is not int or not 0 <= rate <= 18446744073709551615):
        raise ValueError('invalid native pacing ceiling')


def environment(base, rate):
    validate_rate(rate)
    result = {name: value for name, value in base.items() if name not in ENVIRONMENT}
    if rate is not None:
        result.update(NETZ_KCP_PACING='1', NETZ_KCP_PACING_RATE=str(rate))
    return result


def record(path, rate, count, required=False):
    validate_rate(rate)
    objects = [json.loads(line) for line in path.read_text().splitlines() if line.startswith('{')]
    actual = [obj['pacing'] for obj in objects if 'pacing' in obj]
    if not actual and not required and rate is None:
        return None
    expected = dict(enabled=rate is not None, max_bytes_per_second=rate or 0,
                    burst_packets=10, queue_packets=64, max_queue_delay_ms=10,
                    verified_connections=count)
    if len(actual) != 1 or actual[0] != expected or any(type(actual[0][key]) is not type(value)
                                                      for key, value in expected.items()):
        raise ValueError('wrong actual native pacing policy')
    return actual[0]


def peer_records(directory, trial, rate):
    name = f"{trial['condition']}-{trial['mode']}-{trial['payload']}-r{trial['pair']}-{trial['protocol']}"
    native = trial['implementation'] == 'netz'
    values = {role: record(directory / f'{name}-{role}.log', rate if native else None, 1,
                           required=native and rate is not None) for role in ('client', 'server')}
    if not native and any(value is not None for value in values.values()):
        raise ValueError('unexpected native pacing receipt from stock Go')
    return values
