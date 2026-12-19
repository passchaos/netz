# Header budget and reachable packet bounds

The runtime initializes traffic keys through `crypto.Context.init` with default
`Limits`. Every fresh packet passes `Context.seal`, which checks `needsUpdate`
before encryption and increments both the global and per-epoch packet counters
after successful sealing. A valid limit permits at most `2^20` fresh records per
traffic-key epoch. `keys.Slot.epoch` is u16, starts at zero, and `Slot.next`
returns `KeyEpochExhausted` instead of wrapping beyond 65535.

Therefore a normally initialized runtime can seal at most
`65536 * 2^20 = 2^36` fresh packets before key exhaustion. Early key rotation or
the plaintext-byte limit can reduce that number. The compact header's packet
limit is `2^48`, so this valid runtime lifecycle cannot cross from a compact
packet to a legacy packet because of counter width. Key-confirmation retries
reuse their cached authenticated packet through `owner.sendFrom`; they do not
create fresh packet numbers or bypass the per-epoch budget. Fresh confirmation
records use `Context.seal` as well.

Budget promotion uses exactly the same `Context.usesCompactHeader` predicate as
encryption: negotiated compact TX, an ID below `2^48`, and a packet number below
`2^48`. High IDs or explicitly pre-seeded high counters retain the legacy
packing budget before promotion. Generic crypto's legacy 64-bit packet format
and its existing fallback tests remain unchanged; the runtime reachability
bound does not redefine that generic crypto interface.

For negotiated physical MTU `M`, FEC overhead `F` is either zero or
`fec.packet.overhead = 11` (nine header bytes plus two length bytes):

- Legacy ARQ budget `L = M - 44 - F` gives `L + F + 44 = M`.
- Compact ARQ capacity `C = M - 33 - F` gives `C + F + 33 = M`.
- The packet, pending-read and FEC payload capacities cover `C` from creation.
- The active core packing limit starts at `L` and changes to `C` only after
  authenticated compact confirmation.
- `Session.setMtuWithinCapacity` checks range, queued/in-flight fragment lengths
  and owned buffer capacity before changing the limit and congestion credit.

The tests verify these equations for physical MTUs 256, 1280, 9000 and 65507,
with FEC on/off, explicit legacy/compact eligibility and capacity transition
failure atomicity. Real connected UDP peers transfer four full-MSS payloads
with and without FEC. Full source, build and fixed-image evidence accompanies
the qualification; all original hot type sizes/member offsets remain required.
