/**
 * Tests for Ed25519 signature verification and chain verification edge cases.
 *
 * Uses @noble/ed25519 to generate real key pairs for end-to-end tests.
 */

import { describe, it, expect } from 'vitest';
import * as ed25519 from '@noble/ed25519';
import {
  computeMomentumHash,
  verifySignature,
  verifyMomentum,
  verifyMomentumChain,
  computeContentHash,
} from '../src/verifier.js';
import { bytesEqual } from '../src/hash.js';
import type { MomentumHeader } from '../src/types.js';

/**
 * Build a fully valid momentum with a real Ed25519 signature.
 * This is the gold-standard test: if the hash and signature both
 * verify, the implementation matches go-zenon's logic.
 */
async function makeSignedMomentum(
  height: bigint,
  prevHash: Uint8Array,
  privateKey: Uint8Array,
): Promise<MomentumHeader> {
  const publicKey = await ed25519.getPublicKeyAsync(privateKey);
  const m: MomentumHeader = {
    version: 1n,
    chainIdentifier: 1n,
    hash: new Uint8Array(32),
    previousHash: prevHash,
    height,
    timestamp: 1637755200n + height * 10n,
    data: new Uint8Array(0),
    content: [],
    changesHash: new Uint8Array(32),
    publicKey,
    signature: new Uint8Array(64),
  };

  // Compute the real hash
  m.hash = computeMomentumHash(m);

  // Sign the hash with the real private key
  m.signature = await ed25519.signAsync(m.hash, privateKey);

  return m;
}

describe('Ed25519 signature verification', () => {
  // Deterministic private key for testing (32 random bytes, fixed for reproducibility)
  const testPrivateKey = new Uint8Array(32);
  testPrivateKey[0] = 0x42;
  testPrivateKey[1] = 0x13;
  testPrivateKey[31] = 0xFF;

  it('verifies a correctly signed momentum', async () => {
    const m = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    const valid = await verifySignature(m);
    expect(valid).toBe(true);
  });

  it('rejects a momentum with corrupted signature', async () => {
    const m = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    m.signature[0] ^= 0xFF; // corrupt one byte
    const valid = await verifySignature(m);
    expect(valid).toBe(false);
  });

  it('rejects a momentum with wrong public key', async () => {
    const m = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    // Use a different key
    const otherKey = new Uint8Array(32);
    otherKey[0] = 0x99;
    m.publicKey = await ed25519.getPublicKeyAsync(otherKey);
    const valid = await verifySignature(m);
    expect(valid).toBe(false);
  });

  it('rejects empty public key', async () => {
    const m = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    m.publicKey = new Uint8Array(0);
    const valid = await verifySignature(m);
    expect(valid).toBe(false);
  });

  it('rejects wrong-length public key', async () => {
    const m = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    m.publicKey = new Uint8Array(16); // too short
    const valid = await verifySignature(m);
    expect(valid).toBe(false);
  });

  it('rejects wrong-length signature', async () => {
    const m = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    m.signature = new Uint8Array(32); // too short
    const valid = await verifySignature(m);
    expect(valid).toBe(false);
  });
});

describe('full momentum verification with real signatures', () => {
  const testPrivateKey = new Uint8Array(32);
  testPrivateKey[0] = 0x42;
  testPrivateKey[1] = 0x13;
  testPrivateKey[31] = 0xFF;

  it('verifyMomentum passes for valid signed momentum', async () => {
    const m = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    const result = await verifyMomentum(m);
    expect(result.valid).toBe(true);
    expect(result.error).toBeUndefined();
  });

  it('verifyMomentum fails for corrupted hash', async () => {
    const m = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    m.hash[0] ^= 0xFF;
    const result = await verifyMomentum(m);
    expect(result.valid).toBe(false);
    expect(result.error).toContain('Hash mismatch');
  });

  it('verifyMomentum fails for corrupted signature', async () => {
    const m = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    m.signature[0] ^= 0xFF;
    const result = await verifyMomentum(m);
    expect(result.valid).toBe(false);
    expect(result.error).toContain('Invalid signature');
  });
});

describe('chain verification with real signatures', () => {
  const testPrivateKey = new Uint8Array(32);
  testPrivateKey[0] = 0x42;
  testPrivateKey[1] = 0x13;
  testPrivateKey[31] = 0xFF;

  it('verifies a valid 3-momentum chain', async () => {
    const m1 = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    const m2 = await makeSignedMomentum(2n, m1.hash, testPrivateKey);
    const m3 = await makeSignedMomentum(3n, m2.hash, testPrivateKey);

    const result = await verifyMomentumChain([m1, m2, m3]);
    expect(result.valid).toBe(true);
    expect(result.verifiedCount).toBe(3);
    expect(result.tipHeight).toBe(3n);
    expect(bytesEqual(result.tipHash, m3.hash)).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it('detects chain break (wrong prevHash)', async () => {
    const m1 = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    // m2 links to wrong prevHash
    const m2 = await makeSignedMomentum(2n, new Uint8Array(32).fill(0xFF), testPrivateKey);

    const result = await verifyMomentumChain([m1, m2]);
    expect(result.valid).toBe(false);
    expect(result.verifiedCount).toBe(1);
    expect(result.errors[0]).toContain('Chain break');
  });

  it('detects height gap', async () => {
    const m1 = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    // m3 at height 3 instead of 2, but links to m1
    const m3 = await makeSignedMomentum(3n, m1.hash, testPrivateKey);

    const result = await verifyMomentumChain([m1, m3]);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain('Height gap');
  });

  it('verifies chain with checkpoint at same height', async () => {
    const m1 = await makeSignedMomentum(5n, new Uint8Array(32), testPrivateKey);
    const result = await verifyMomentumChain([m1], { height: 5n, hash: m1.hash });
    // Hash matches checkpoint, then signature check
    expect(result.valid).toBe(true);
    expect(result.verifiedCount).toBe(1);
  });

  it('verifies chain with checkpoint at height - 1', async () => {
    const checkpointHash = new Uint8Array(32).fill(0x42);
    const m1 = await makeSignedMomentum(6n, checkpointHash, testPrivateKey);
    const result = await verifyMomentumChain([m1], { height: 5n, hash: checkpointHash });
    expect(result.valid).toBe(true);
    expect(result.verifiedCount).toBe(1);
  });

  it('rejects chain with mismatched checkpoint hash', async () => {
    const m1 = await makeSignedMomentum(5n, new Uint8Array(32), testPrivateKey);
    const wrongHash = new Uint8Array(32).fill(0xFF);
    const result = await verifyMomentumChain([m1], { height: 5n, hash: wrongHash });
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain('does not match checkpoint');
  });

  it('rejects chain with non-adjacent checkpoint height', async () => {
    const m1 = await makeSignedMomentum(10n, new Uint8Array(32), testPrivateKey);
    const result = await verifyMomentumChain([m1], { height: 5n, hash: new Uint8Array(32) });
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain('does not follow checkpoint');
  });

  it('stops verification at first bad momentum in chain', async () => {
    const m1 = await makeSignedMomentum(1n, new Uint8Array(32), testPrivateKey);
    const m2 = await makeSignedMomentum(2n, m1.hash, testPrivateKey);
    const m3 = await makeSignedMomentum(3n, m2.hash, testPrivateKey);
    // Corrupt m2 signature
    m2.signature[0] ^= 0xFF;

    const result = await verifyMomentumChain([m1, m2, m3]);
    expect(result.valid).toBe(false);
    expect(result.verifiedCount).toBe(1); // only m1 verified
    expect(result.errors[0]).toContain('Invalid signature');
  });
});

describe('content hash with non-empty content', () => {
  it('content changes the momentum hash', async () => {
    const emptyContent: MomentumHeader = {
      version: 1n,
      chainIdentifier: 1n,
      hash: new Uint8Array(32),
      previousHash: new Uint8Array(32),
      height: 1n,
      timestamp: 1000n,
      data: new Uint8Array(0),
      content: [],
      changesHash: new Uint8Array(32),
      publicKey: new Uint8Array(32),
      signature: new Uint8Array(64),
    };

    const withContent: MomentumHeader = {
      ...emptyContent,
      content: [{
        address: new Uint8Array(20).fill(0x01),
        hash: new Uint8Array(32).fill(0xAA),
        height: 1n,
      }],
    };

    const h1 = computeMomentumHash(emptyContent);
    const h2 = computeMomentumHash(withContent);
    expect(bytesEqual(h1, h2)).toBe(false);
  });
});
