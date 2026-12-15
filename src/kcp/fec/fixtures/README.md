# Reed-Solomon interoperability vectors

Generated with `github.com/klauspost/reedsolomon v1.14.2`, commit
`af9e2b1b1bad1889954523347758996aafd9c805`, using its default systematic
Vandermonde matrix and primitive polynomial 0x11d. Data/parity combinations are
1/1, 2/1, 2/2, 3/2, 10/3, and 32/16, each with 257-byte shards. Input byte
`j` of data shard `i` is `(i * 77 + j * 13) mod 256`.

The unit test compares every encoded shard byte, then removes as many data
shards as there are parity shards and verifies exact reconstruction. The
fixture generator and pinned Go manifest are kept here for replay.
