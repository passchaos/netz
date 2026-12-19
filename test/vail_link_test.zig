//! Verify the consumer's optimized Vail signatures against Zig's oracle.
const std = @import("std");
const vail = @import("vail");

test "Vail Ed25519 signatures match the standard library through the Netz dependency graph" {
    const message = "netz optimized crypto link";
    const keys = try vail.crypto.ed25519.generateKeyPairDeterministic(.{11} ** 32);
    const oracle = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(.{11} ** 32);
    try std.testing.expectEqualSlices(u8, &oracle.public_key.toBytes(), &keys.public_key.toBytes());
    const signature = try vail.crypto.ed25519.sign(keys, message, null);
    try signature.verify(message, oracle.public_key);
    const oracle_signature = try oracle.sign(message, null);
    try vail.crypto.ed25519.verify(oracle_signature, message, keys.public_key);
    try std.testing.expectError(error.SignatureVerificationFailed, vail.crypto.ed25519.verify(signature, "changed message", keys.public_key));
}

test "Vail P256 verifies standard library signatures through the Netz dependency graph" {
    const message = "netz optimized crypto link";
    const p256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const keys = try p256.KeyPair.generateDeterministic(.{19} ** p256.KeyPair.seed_length);
    const signature = try keys.sign(message, null);
    try vail.crypto.p256.verify(std.crypto.hash.sha2.Sha256, message, signature, keys.public_key);
    try std.testing.expectError(error.SignatureVerificationFailed, vail.crypto.p256.verify(std.crypto.hash.sha2.Sha256, "changed message", signature, keys.public_key));
}
