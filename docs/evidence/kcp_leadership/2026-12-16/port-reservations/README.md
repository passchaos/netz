# Reserve benchmark UDP ports through peer startup

The first complete data-recovery production attempt contains 447 successful
transfers and one failed stock-Go startup. The server reports `bind: address
already in use`; its client then fails a barrier, and neither emits a completed
workload record. The independent checker rejects the whole matrix. All samples
and the failed logs remain under ../data-recovery-production/; no failed pair
is replaced or removed.

The controller previously closed both selected endpoint sockets before creating
the relay's ephemeral UDP socket. The relay could choose a selected peer port.
Two deterministic regressions use real UDP bind ownership to reproduce that
both ports are already free during relay construction on the old code.

The fixed driver keeps both reservations alive while allocating the relay,
then closes each reservation immediately before launching its own peer. It
keeps the client's reservation through server startup. All remaining leases
close on process-start failure; an unstarted relay closes safely. Completed
records retain the selected endpoint and relay ports for diagnosis.

Both ownership/failed-spawn tests now pass. Five existing evidence-checker tests
still pass. A separate real UDP smoke uses the pushed rate baseline
547de2b3d and the pinned unchanged stock-Go binary: all 16 loss/FEC/congestion
echo/bulk transfers complete, and the independent checksum/configuration/RSS
checker passes. Binary/source/runner hashes and all logs are preserved in
../port-reservations-smoke/.

This changes untimed startup only. The data-recovery source remains a separate
unfinished functional change. Re-run its entire original production matrix in
a new output directory before qualification. Subsequent optimization and
acceptance focus only on the current Linux/aarch64 host, as requested by the user.
