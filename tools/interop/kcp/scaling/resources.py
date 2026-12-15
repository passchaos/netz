"""Capture both peers' CPU usage and their own address-space peak RSS on Linux."""
import os
from pathlib import Path
import time


def sample_rss(pid, executable):
    """Ignore taskset and the inherited controller image before exec."""
    try:
        proc = Path('/proc') / str(pid)
        if (proc / 'exe').resolve(strict=True) != executable:
            return None
        fields = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines() if ':' in line)
        return int(fields['VmHWM'].split()[0])
    except (FileNotFoundError, ProcessLookupError, PermissionError, KeyError):
        return None


def wait_peers(processes, executable, deadline):
    pending = set(processes)
    peaks = {role: 0 for role in pending}
    samples = {role: 0 for role in pending}
    resources = {}
    while pending:
        for role in list(pending):
            process = processes[role]
            rss = sample_rss(process.pid, executable)
            if rss is not None:
                peaks[role] = max(peaks[role], rss)
                samples[role] += 1
            pid, status, usage = os.wait4(process.pid, os.WNOHANG)
            if pid:
                process.returncode = os.waitstatus_to_exitcode(status)
                resources[role] = {
                    'exit_code': process.returncode,
                    'user_s': usage.ru_utime, 'system_s': usage.ru_stime,
                    'max_rss_kib': usage.ru_maxrss,
                    'process_peak_rss_kib': peaks[role] if samples[role] else None,
                    'rss_samples': samples[role],
                }
                pending.remove(role)
        if pending and time.monotonic() >= deadline:
            raise TimeoutError(f'benchmark peers exceeded deadline: {sorted(pending)}')
        if pending:
            time.sleep(0.01)
    return resources
