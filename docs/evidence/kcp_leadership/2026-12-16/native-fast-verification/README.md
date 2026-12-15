# Native UDP fast path verification

Debug and ReleaseFast pass 97 tests, including official ikcp interoperability,
real UDP FEC example, IPv4/IPv6 raw metadata/truncation/empty messages, expired
ready-packet preservation and cancellation while yielding after packet commit.
Windows GNU compiles the standard I/O fallback. Real UDP tests drop the first
confirmation and restart the server at the same port during provisional connect;
fresh keys and a single admission are verified. Real UDP relay tests validate
serialization, drop-tail memory bounds, burst identity and seeded reordering.

A CPU preflight initially rejected explicit benchmark CPUs after the tool process
inherited affinity 0-3. No peers launched; logs are retained. Only benchmark child
processes were launched with the original available CPU set and then pinned to
their recorded client/server/relay CPUs. No running compiler was restarted.

The original, impaired and direct-pair matrices retain every raw sample. The
full industry-leading goal remains active until all outstanding gates pass.
