# Runtime packet MTU and core packing capacity

Runtime `Options.parameters.mtu` is the maximum authenticated UDP packet size.
A connection uses the minimum local/remote value. The ARQ packing limit excludes
the authenticated header/tag and, when enabled, FEC framing. Legacy records have
44 bytes of authenticated overhead; negotiated compact records have 33 bytes.
Native FEC framing adds 11 bytes in either format.

Peers reserve storage for the largest negotiated compact payload while initially
packing to the legacy limit. Authenticated compact confirmation promotes plain
ARQ within that storage. FEC additionally requires confirmation of the peer's
full receive capacity; compact format alone does not establish an older FEC
decoder's bound.

Initial connect confirmation retains all original legacy header values. Only a
peer that has authenticated the compact marker may send a capacity-bearing
reply in legacy routing metadata. New peers confirm their reverse receive
capacity in an authenticated spare bit of subsequent ordinary compact records,
retaining the 33-byte overhead and nonce. The server can start with the legacy
packing budget and promotes it when the first such client record arrives.
No additional handshake packet or round trip is required.

Recent compact peers retain compact headers with the legacy FEC payload limit.
Peers predating compact support retain the legacy header and packing limit;
their full 32-bit seen-epoch interpretation remains valid. The same crypto
predicate chooses the outbound format and permits promotion.

FEC capacity confirmation is established once per connection instance. Later
capacity-bearing records reuse that state and preserve a smaller packing limit
selected after negotiation. Failed packing promotion leaves confirmation unset,
so restoring packet storage permits another attempt. Both behaviours avoid
repeating the negotiation work for every ordinary authenticated record.

For a physical MTU of 1280:

| Mode | Legacy ARQ packet | Compact ARQ packet | Compact KCP MSS |
|---|---:|---:|---:|
| FEC off | 1236 | 1247 | 1223 |
| FEC on | 1225 | 1236 | 1212 |

The KCP MSS excludes its 24-byte ARQ header. Runtime pending-read and FEC
encoding/decoding capacities cover the full negotiated ARQ packet. Unreliable
datagrams bypass ARQ/FEC framing and use the full authenticated record budget:
1247 payload bytes with negotiated compact headers or 1236 with legacy headers
at a 1280-byte MTU. High connection IDs or pre-seeded counters retain the
legacy header and bound.

Core `Session.setMtu` retains its allocating behavior. The additional
`Session.setMtuWithinCapacity` changes only the packing limit and congestion
byte credit within the currently owned `packet_buffer`:

```zig
var session = try netz.kcp.Session.init(allocator, conversation_id,
    .{ .mtu = 1400 }, output);
defer session.deinit();
try session.setMtuWithinCapacity(1200); // retains 1400-byte storage
try session.setMtuWithinCapacity(1400); // reuses that storage
try session.setMtu(1600);              // allocates larger storage
```

Both operations reject values outside 50..65507 and incompatible queued or
in-flight fragment sizes with `MtuBusy`. The capacity operation additionally
returns `MtuCapacityExceeded` when the requested limit exceeds owned storage.
Failure leaves the packing limit, buffer, existing data and congestion credit
unchanged. `packet_buffer.len` represents owned capacity after a capacity-only
change, while `config.mtu` is the active packet packing limit.

Packet/nonce and key-update limits remain unchanged. Runtime contexts exhaust
their u16 traffic-key epochs before reaching the compact packet-number boundary;
generic crypto still chooses legacy headers for high IDs/pre-seeded counters.
Detailed bounds and current qualification are in
[MTU evidence](../evidence/kcp_leadership/2026-12-19/confirmed-arq-mtu/README.md).
The complete strongest-KCP goal and outstanding gates remain indexed in
[ACCEPTANCE.md](ACCEPTANCE.md) and [NEXT.md](NEXT.md).
