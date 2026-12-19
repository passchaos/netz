# Linux ARM64 Vail linkage

The full QUIC ReleaseFast gate fails to link six alternate Vail Ed25519/P256
symbols in `release.log`. Vail injects its alternate assembly for macOS; Linux
consumers need to attach those sources to the dependency module.

`build/vail_asm.zig` links four P256 sources and generates ELF-compatible
Ed25519 sources by translating PAGE/PAGEOFF references. The gate applies to
Linux/aarch64 ReleaseFast and ReleaseSafe. `test-vail-link` remains available
for other modes and validates the consumer dependency graph.

Both Debug and ReleaseFast pass two tests. Ed25519 keys/signatures match the
Zig oracle in both directions, and P256 verifies the oracle signature. Both
reject altered messages. Logs are `vail-link-debug.log` and
`vail-link-release.log`. The full QUIC ReleaseFast rerun is an additional
running gate; its final log is `release-linked.log`.
