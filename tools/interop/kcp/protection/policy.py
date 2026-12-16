"""Validate requested native protection and match actual peer policy records."""
import json

DEFAULT = dict(max_group_age_ms=5, max_retained_age_ms=100,
               min_parity_data_shards=1, skip_parity_gap_ms=0)
ENVIRONMENT = dict(zip(DEFAULT, [
    'NETZ_KCP_FEC_GROUP_AGE_MS', 'NETZ_KCP_FEC_RETAINED_AGE_MS',
    'NETZ_KCP_FEC_MIN_PARITY_DATA', 'NETZ_KCP_FEC_SKIP_GAP_MS']))


def requested(values):
    if values is None:
        return None
    if len(values) != 4 or any(type(value) is not int for value in values):
        raise ValueError('four integer FEC policy values required')
    age, retained, minimum, gap = values
    if not (1 <= age <= 60000 and 1 <= retained <= 60000 and 1 <= minimum <= 10 and 0 <= gap <= 60000):
        raise ValueError('invalid FEC policy bounds for the 10+3 profile')
    return dict(zip(DEFAULT, values))


def environment(base, policy, enabled):
    result = {key: value for key, value in base.items() if key not in ENVIRONMENT.values()}
    if policy is not None and enabled:
        result.update({ENVIRONMENT[key]: str(value) for key, value in policy.items()})
    return result


def record(path, required=False):
    records = [json.loads(line)['fec_policy'] for line in path.read_text().splitlines()
               if line.startswith('{"fec_policy":')]
    if len(records) > 1:
        raise ValueError('duplicate FEC policy records')
    if not records and required:
        raise ValueError('missing FEC policy record')
    return records[0] if records else None


def expected(policy, enabled, count):
    return {**(policy or DEFAULT), 'verified_connections': count} if enabled else None


def validate(actual, policy, enabled, count, native=True, required=False):
    if policy is not None:
        if type(policy) is not dict or set(policy) != set(DEFAULT):
            raise ValueError('invalid requested FEC policy shape')
        requested([policy[key] for key in DEFAULT])
    if actual is not None and (type(actual) is not dict or set(actual) != {*DEFAULT, 'verified_connections'}
                               or any(type(value) is not int for value in actual.values())):
        raise ValueError('invalid actual FEC policy shape or numeric types')
    wanted = expected(policy, enabled and native, count)
    # Existing frozen native binaries predate these records. Custom settings
    # always require actual confirmation; new qualification requires it too.
    if native and enabled and actual is None and policy is None and not required:
        return
    if actual != wanted:
        raise ValueError('actual FEC policy differs from requested policy or verified connection count')
