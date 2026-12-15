# Native authenticated packet codec

AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 use prepared vail contexts.
HKDF-SHA256 derives directional secrets with connection/suite domain separation.
The complete packet and traffic-secret vectors match an independent locked Go
implementation. Tests cover every-byte tampering, direction/transcript isolation,
replay/reordering/counter boundaries, key updates/confirmation, previous-key
reordering, output sizing, and authentication/key usage budgets.

The integrated suite passes 48 tests (44 native/aggregation and four official
KCP interoperation cases). Debug, ReleaseFast and Windows compilation pass.
These are established-packet building blocks; fresh authenticated handshake
transcripts and production UDP lifecycle remain mandatory unfinished gates.
