"""Sample short QUIC and long KCP peers with the same Linux observation loop."""
import os
import time


def wait_peers(processes, executable, deadline, sample_rss):
    pending = set(processes)
    peaks = {role: 0 for role in pending}
    samples = {role: 0 for role in pending}
    resources = {}
    while pending:
        for role in sorted(pending):
            process = processes[role]
            rss = sample_rss(process.pid, executable)
            if rss is not None:
                peaks[role] = max(peaks[role], rss)
                samples[role] += 1
            pid, status, usage = os.wait4(process.pid, os.WNOHANG)
            if pid:
                process.returncode = os.waitstatus_to_exitcode(status)
                resources[role] = {
                    'exit_code': process.returncode, 'user_s': usage.ru_utime,
                    'system_s': usage.ru_stime, 'max_rss_kib': usage.ru_maxrss,
                    'process_peak_rss_kib': peaks[role] if samples[role] else None,
                    'rss_samples': samples[role],
                }
                pending.remove(role)
        if pending and time.monotonic() >= deadline:
            raise TimeoutError('benchmark peers exceeded deadline: ' + str(sorted(pending)))
        if pending:
            # 300 loopback QUIC echoes can finish within the older 10ms poll.
            time.sleep(0.0005)
    return resources
