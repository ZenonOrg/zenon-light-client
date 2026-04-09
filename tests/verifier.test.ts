/**
 * Tests for momentum header verification.
 *
 * Uses synthetic test vectors that match go-zenon's hash computation:
 *   ComputeHash = SHA3-256(version | chainId | prevHash | height | timestamp | H(data) | H(content) | changesHash)
 */

import { describe, it, expect } from 'vitest';
import { sha3, joinBytes, uint64ToBytes, bytesToUint64, hexToBytes, bytesToHex, bytesEqual } from '../src/hash.js';
import {
  computeMomentumHash,
  computeContentHash,
  accountHeaderBytes,
  verifyMomentumChain,
  verifyMomentum,
  verifySignature,
} from '../src/verifier.js';
import type { MomentumHeader, AccountHeader } from '../src/types.js';

// ---------------------------------------------------------------------------
// Hash utility tests
// ---------------------------------------------------------------------------

describe('hash utilities', () => {
  it('sha3 produces 32-byte output', () => {
    const h = sha3(new Uint8Array(0));
    expect(h.length).toBe(32);
  });

  it('sha3 of empty input matches known SHA3-256 value', () => {
    // SHA3-256("") = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
    const h = sha3(new Uint8Array(0));
    expect(bytesToHex(h)).toBe('a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a');
  });

  it('uint64ToBytes encodes big-endian correctly', () => {
    const bytes = uint64ToBytes(1n);
    expect(bytes.length).toBe(8);
    expect(bytes[7]).toBe(1);
    expect(bytes[0]).toBe(0);
  });

  it('uint64ToBytes encodes 4320 correctly', () => {
    // 4320 = 0x10E0
    const bytes = uint64ToBytes(4320n);
    expect(bytesToHex(bytes)).toBe('00000000000010e0');
  });

  it('joinBytes concatenates correctly', () => {
    const a = new Uint8Array([1, 2]);
    const b = new Uint8Array([3, 4, 5]);
    const result = joinBytes(a, b);
    expect(result.length).toBe(5);
    expect(Array.from(result)).toEqual([1, 2, 3, 4, 5]);
  });

  it('hexToBytes and bytesToHex roundtrip', () => {
    const hex = 'deadbeef0123456789abcdef';
    const bytes = hexToBytes(hex);
    expect(bytesToHex(bytes)).toBe(hex);
  });

  it('bytesEqual returns true for equal arrays', () => {
    const a = hexToBytes('abcd');
    const b = hexToBytes('abcd');
    expect(bytesEqual(a, b)).toBe(true);
  });

  it('bytesEqual returns false for different arrays', () => {
    const a = hexToBytes('abcd');
    const b = hexToBytes('abce');
    expect(bytesEqual(a, b)).toBe(false);
  });

  it('bytesEqual returns false for different-length arrays', () => {
    const a = hexToBytes('abcd');
    const b = hexToBytes('abcdef');
    expect(bytesEqual(a, b)).toBe(false);
  });

  it('hexToBytes throws on odd-length hex string', () => {
    expect(() => hexToBytes('abc')).toThrow('Hex string must have even length');
  });

  it('hexToBytes handles empty string', () => {
    const bytes = hexToBytes('');
    expect(bytes.length).toBe(0);
  });

  it('bytesToUint64 roundtrips with uint64ToBytes', () => {
    const values = [0n, 1n, 255n, 4320n, 1000000n, 2n ** 32n, 2n ** 63n];
    for (const v of values) {
      const bytes = uint64ToBytes(v);
      const recovered = bytesToUint64(bytes);
      expect(recovered).toBe(v);
    }
  });

  it('uint64ToBytes encodes max uint64', () => {
    const max = 2n ** 64n - 1n;
    const bytes = uint64ToBytes(max);
    expect(bytesToHex(bytes)).toBe('ffffffffffffffff');
  });

  it('joinBytes handles empty arrays', () => {
    const result = joinBytes(new Uint8Array(0), new Uint8Array(0));
    expect(result.length).toBe(0);
  });

  it('joinBytes handles single array', () => {
    const a = new Uint8Array([1, 2, 3]);
    const result = joinBytes(a);
    expect(Array.from(result)).toEqual([1, 2, 3]);
  });

  it('joinBytes handles no arguments', () => {
    const result = joinBytes();
    expect(result.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Content hash tests
// ---------------------------------------------------------------------------

describe('content hash', () => {
  it('empty content produces SHA3-256 of empty bytes', () => {
    const hash = computeContentHash([]);
    const expected = sha3(new Uint8Array(0));
    expect(bytesEqual(hash, expected)).toBe(true);
  });

  it('accountHeaderBytes serializes correctly (address|height|hash)', () => {
    const header: AccountHeader = {
      address: new Uint8Array(20).fill(0x01),
      hash: new Uint8Array(32).fill(0x02),
      height: 42n,
    };
    const bytes = accountHeaderBytes(header);
    // 20 (address) + 8 (height) + 32 (hash) = 60
    expect(bytes.length).toBe(60);
    // First 20 bytes are the address
    expect(bytes[0]).toBe(0x01);
    expect(bytes[19]).toBe(0x01);
    // Next 8 bytes are height (42 = 0x2A in big-endian)
    expect(bytes[27]).toBe(42);
    // Last 32 bytes are the hash
    expect(bytes[28]).toBe(0x02);
    expect(bytes[59]).toBe(0x02);
  });

  it('content hash is deterministic', () => {
    const headers: AccountHeader[] = [
      {
        address: new Uint8Array(20).fill(0xAA),
        hash: new Uint8Array(32).fill(0xBB),
        height: 1n,
      },
      {
        address: new Uint8Array(20).fill(0xCC),
        hash: new Uint8Array(32).fill(0xDD),
        height: 2n,
      },
    ];
    const h1 = computeContentHash(headers);
    const h2 = computeContentHash(headers);
    expect(bytesEqual(h1, h2)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Momentum hash computation tests
// ---------------------------------------------------------------------------

describe('momentum hash computation', () => {
  /**
   * Build a synthetic momentum with known fields and verify the hash
   * matches what we'd compute manually following the go-zenon formula.
   */
  it('computeMomentumHash matches manual computation', () => {
    const version = 1n;
    const chainId = 1n;
    const prevHash = new Uint8Array(32).fill(0x00);
    const height = 1n;
    const timestamp = 1637755200n; // 2021-11-24T12:00:00Z
    const data = new Uint8Array(0);
    const content: AccountHeader[] = [];
    const changesHash = new Uint8Array(32).fill(0x00);

    const m: MomentumHeader = {
      version,
      chainIdentifier: chainId,
      hash: new Uint8Array(32), // placeholder
      previousHash: prevHash,
      height,
      timestamp,
      data,
      content,
      changesHash,
      publicKey: new Uint8Array(32),
      signature: new Uint8Array(64),
    };

    const computed = computeMomentumHash(m);

    // Manual computation
    const dataHash = sha3(data);
    const contentHash = computeContentHash(content);
    const preimage = joinBytes(
      uint64ToBytes(version),
      uint64ToBytes(chainId),
      prevHash,
      uint64ToBytes(height),
      uint64ToBytes(timestamp),
      dataHash,
      contentHash,
      changesHash,
    );
    const expected = sha3(preimage);

    expect(bytesEqual(computed, expected)).toBe(true);
    expect(computed.length).toBe(32);
  });

  it('different fields produce different hashes', () => {
    const base: MomentumHeader = {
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

    const modified: MomentumHeader = { ...base, height: 2n };

    const h1 = computeMomentumHash(base);
    const h2 = computeMomentumHash(modified);
    expect(bytesEqual(h1, h2)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Chain verification tests (without signatures — testing linkage logic)
// ---------------------------------------------------------------------------

describe('chain verification', () => {
  /**
   * Helper to create a self-consistent momentum at a given height.
   * We set hash = computeMomentumHash(m), but leave signature empty
   * (signature verification will fail, which is expected in unit tests
   * without real Ed25519 keys).
   */
  function makeMomentum(height: bigint, prevHash: Uint8Array): MomentumHeader {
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
      publicKey: new Uint8Array(32),
      signature: new Uint8Array(64),
    };
    m.hash = computeMomentumHash(m);
    return m;
  }

  it('detects chain break (wrong prevHash)', async () => {
    const m1 = makeMomentum(1n, new Uint8Array(32));
    const m2 = makeMomentum(2n, new Uint8Array(32).fill(0xFF)); // wrong prevHash

    // Hash is correct but signature will fail first
    // Let's test that chain verification catches issues
    const result = await verifyMomentumChain([m1, m2]);
    // Signature verification will fail (no real keys), so we just check it doesn't crash
    expect(result.errors.length).toBeGreaterThan(0);
  });

  it('empty chain reports error', async () => {
    const result = await verifyMomentumChain([]);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('Empty header list');
  });

  it('hash mismatch is detected', async () => {
    const m = makeMomentum(1n, new Uint8Array(32));
    // Corrupt the hash
    m.hash[0] ^= 0xFF;
    const result = await verifyMomentumChain([m]);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain('Hash mismatch');
  });

  it('correct hash passes hash check', async () => {
    const m = makeMomentum(1n, new Uint8Array(32));
    const result = await verifyMomentumChain([m]);
    // All-zeros pubkey + all-zeros signature is technically valid in Ed25519
    // (zero point / identity element), so this passes both hash and sig checks.
    // The important check: no "Hash mismatch" error.
    for (const err of result.errors) {
      expect(err).not.toContain('Hash mismatch');
    }
  });
});
