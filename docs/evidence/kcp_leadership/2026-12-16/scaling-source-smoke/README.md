# Latest source build scaling smoke

Six completed byte-verified trials: eight connections, 1024 bytes, FEC off/on,
shared/isolated native and stock Go. Native frozen at 0e78db017 plus the scaling
build adapter; all source hashes and workload text are retained in results.
Reference uses the reproducible -trimpath -buildvcs=false build. Process peaks
are executable-verified VmHWM. This smoke verifies build/runtime wiring and
is not a performance qualification or leadership claim.
