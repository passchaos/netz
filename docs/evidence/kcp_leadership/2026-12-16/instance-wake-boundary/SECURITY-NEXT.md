# Current security qualification and the next runtime check

Current source has direct tests for every configured AEAD suite, authenticated
routing, tamper/replay rejection, directional/transcript/connection isolation,
previous-epoch packet reordering, transmit confirmation, short buffers, packet
counter exhaustion and bounded authentication failures. Complete packet/key and
handshake vectors are checked against independent Go fixtures. Runtime tests
add invalid close metadata, abort versus EOF, provisional-handshake cancellation,
admission limits, instance reuse, source-bound cookies and allocator cleanup.
These prove their named cases; expanded runtime security qualification remains
part of the original active goal.

One next case needs direct evidence: unidirectional OOB traffic when a key-update
confirmation is lost. crypto/context.zig blocks another update while the current
transmit epoch remains unconfirmed. runtime/peer.zig sends a pong on an observed
receive-key update and on a ping; its current tick covers ARQ, FEC and close work.
OOB input has no ordinary reliable ACK. Existing context tests supply a
confirmation directly, so they do not establish runtime recovery for this loss.
This was an identified coverage gap at this checkpoint. The subsequent
[key-confirmation qualification](../../2026-12-17/key-confirmation/README.md)
reproduces the single-direction failure and a simultaneous-update deadlock,
then verifies the bounded runtime repair. Preserve this original investigation
as the reason for that separate change.

After the current fixed-source wake qualification, use small valid crypto
budgets on real connected UDP peers with their owned pumps running, drop the
first encrypted pong, and require verified OOB delivery through another update.
Inspect nonce/epoch progression, the original deadline, replay state, close and
instance lifetime. Any repair must preserve AEAD packet/byte budgets and safe
counter exhaustion, bound confirmation traffic and retained ciphertext, and
must not turn unauthenticated replay into a state update. Qualify this as a
separate functional change with its own commit/pull/reverification/push.
