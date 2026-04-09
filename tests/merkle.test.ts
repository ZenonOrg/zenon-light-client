/**
 * Tests for Merkle / content proof verification.
 */

import { describe, it, expect } from 'vitest';
import { sha3, bytesEqual, hexToBytes } from '../src/hash.js';
import { computeContentHash, accountHeaderBytes } from '../src/verifier.js';
import { verifyAccountInclusion, verifyContentHash, computeDataHash } from '../src/merkle.js';
import type { AccountHeader } from '../src/types.js';

describe('account inclusion verification', () => {
  const header1: AccountHeader = {
    address: new Uint8Array(20).fill(0x01),
    hash: new Uint8Array(32).fill(0xAA),
    height: 10n,
  };

  const header2: AccountHeader = {
    address: new Uint8Array(20).fill(0x02),
    hash: new Uint8Array(32).fill(0xBB),
    height: 20n,
  };

  const content = [header1, header2];
  const contentHash = computeContentHash(content);

  it('finds included account block', () => {
    const result = verifyAccountInclusion(header1, content, contentHash);
    expect(result).toBe(true);
  });

  it('finds second included account block', () => {
    const result = verifyAccountInclusion(header2, content, contentHash);
    expect(result).toBe(true);
  });

  it('rejects account block not in content', () => {
    const missing: AccountHeader = {
      address: new Uint8Array(20).fill(0x03),
      hash: new Uint8Array(32).fill(0xCC),
      height: 30n,
    };
    const result = verifyAccountInclusion(missing, content, contentHash);
    expect(result).toBe(false);
  });

  it('rejects if content hash does not match', () => {
    const fakeHash = new Uint8Array(32).fill(0xFF);
    const result = verifyAccountInclusion(header1, content, fakeHash);
    expect(result).toBe(false);
  });

  it('rejects if content is tampered (extra element)', () => {
    const extra: AccountHeader = {
      address: new Uint8Array(20).fill(0x03),
      hash: new Uint8Array(32).fill(0xCC),
      height: 30n,
    };
    const tamperedContent = [...content, extra];
    // The tampered content will produce a different hash, so it won't match
    const result = verifyAccountInclusion(extra, tamperedContent, contentHash);
    expect(result).toBe(false);
  });
});

describe('content hash verification', () => {
  it('verifyContentHash returns true for matching content', () => {
    const content: AccountHeader[] = [
      {
        address: new Uint8Array(20).fill(0x01),
        hash: new Uint8Array(32).fill(0xAA),
        height: 1n,
      },
    ];
    const hash = computeContentHash(content);
    expect(verifyContentHash(content, hash)).toBe(true);
  });

  it('verifyContentHash returns false for mismatched content', () => {
    const content: AccountHeader[] = [
      {
        address: new Uint8Array(20).fill(0x01),
        hash: new Uint8Array(32).fill(0xAA),
        height: 1n,
      },
    ];
    const fakeHash = new Uint8Array(32).fill(0x00);
    expect(verifyContentHash(content, fakeHash)).toBe(false);
  });
});

describe('data hash', () => {
  it('computeDataHash matches sha3', () => {
    const data = new Uint8Array([1, 2, 3, 4]);
    const h1 = computeDataHash(data);
    const h2 = sha3(data);
    expect(bytesEqual(h1, h2)).toBe(true);
  });

  it('empty data hash is SHA3-256 of empty', () => {
    const h = computeDataHash(new Uint8Array(0));
    expect(h.length).toBe(32);
    // SHA3-256("") known value
    expect(
      bytesEqual(h, hexToBytes('a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a'))
    ).toBe(true);
  });
});
