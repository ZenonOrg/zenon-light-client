/**
 * Tests for hash utility functions — edge cases and error paths.
 */

import { describe, it, expect } from 'vitest';
import {
  sha3,
  joinBytes,
  uint64ToBytes,
  bytesToUint64,
  hexToBytes,
  bytesToHex,
  bytesEqual,
} from '../src/hash.js';

describe('hexToBytes validation', () => {
  it('rejects non-hex characters', () => {
    expect(() => hexToBytes('zzzz')).toThrow('invalid characters');
  });

  it('rejects mixed valid/invalid characters', () => {
    expect(() => hexToBytes('abcxyz')).toThrow('invalid characters');
  });

  it('rejects spaces in hex strings', () => {
    // Even-length with spaces: regex catches invalid chars
    expect(() => hexToBytes('ab  cdef')).toThrow('invalid characters');
    // Odd-length with spaces: length check fires first
    expect(() => hexToBytes('ab cd')).toThrow('Hex string must have even length');
  });

  it('accepts uppercase hex', () => {
    const bytes = hexToBytes('AABBCC');
    expect(Array.from(bytes)).toEqual([0xAA, 0xBB, 0xCC]);
  });

  it('accepts mixed case hex', () => {
    const bytes = hexToBytes('aAbBcC');
    expect(Array.from(bytes)).toEqual([0xAA, 0xBB, 0xCC]);
  });

  it('handles all-zeros', () => {
    const bytes = hexToBytes('00000000');
    expect(bytes.length).toBe(4);
    expect(bytes.every(b => b === 0)).toBe(true);
  });

  it('handles all-FFs', () => {
    const bytes = hexToBytes('ffffffff');
    expect(bytes.length).toBe(4);
    expect(bytes.every(b => b === 0xFF)).toBe(true);
  });
});

describe('uint64ToBytes edge cases', () => {
  it('encodes zero correctly', () => {
    const bytes = uint64ToBytes(0n);
    expect(bytesToHex(bytes)).toBe('0000000000000000');
  });

  it('encodes max uint64 correctly', () => {
    const max = 2n ** 64n - 1n;
    const bytes = uint64ToBytes(max);
    expect(bytesToHex(bytes)).toBe('ffffffffffffffff');
  });

  it('bytesToUint64 rejects short input', () => {
    // DataView will throw RangeError for input shorter than 8 bytes
    expect(() => bytesToUint64(new Uint8Array(4))).toThrow();
  });
});

describe('bytesToHex edge cases', () => {
  it('handles empty array', () => {
    expect(bytesToHex(new Uint8Array(0))).toBe('');
  });

  it('pads single-digit hex values', () => {
    const bytes = new Uint8Array([0, 1, 15]);
    expect(bytesToHex(bytes)).toBe('00010f');
  });
});

describe('sha3 determinism', () => {
  it('produces identical output for identical input', () => {
    const input = new Uint8Array([1, 2, 3, 4, 5]);
    const h1 = sha3(input);
    const h2 = sha3(input);
    expect(bytesEqual(h1, h2)).toBe(true);
  });

  it('produces different output for different input', () => {
    const h1 = sha3(new Uint8Array([1]));
    const h2 = sha3(new Uint8Array([2]));
    expect(bytesEqual(h1, h2)).toBe(false);
  });
});

describe('joinBytes edge cases', () => {
  it('preserves original arrays (no mutation)', () => {
    const a = new Uint8Array([1, 2]);
    const b = new Uint8Array([3, 4]);
    joinBytes(a, b);
    expect(Array.from(a)).toEqual([1, 2]);
    expect(Array.from(b)).toEqual([3, 4]);
  });

  it('handles many small arrays', () => {
    const arrays = Array.from({ length: 100 }, (_, i) => new Uint8Array([i]));
    const result = joinBytes(...arrays);
    expect(result.length).toBe(100);
    expect(result[0]).toBe(0);
    expect(result[99]).toBe(99);
  });
});

describe('bytesEqual edge cases', () => {
  it('empty arrays are equal', () => {
    expect(bytesEqual(new Uint8Array(0), new Uint8Array(0))).toBe(true);
  });

  it('empty vs non-empty are not equal', () => {
    expect(bytesEqual(new Uint8Array(0), new Uint8Array(1))).toBe(false);
  });

  it('arrays differing only at last byte', () => {
    const a = new Uint8Array([1, 2, 3]);
    const b = new Uint8Array([1, 2, 4]);
    expect(bytesEqual(a, b)).toBe(false);
  });
});
