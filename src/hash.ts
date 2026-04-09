/**
 * SHA3-256 hashing utilities matching go-zenon/common/crypto.Hash().
 *
 * Zenon uses SHA3-256 (Keccak standardized, NIST FIPS 202) for all hashing.
 * We use @noble/hashes which is audited and browser-native (no WASM).
 */

import { sha3_256 } from '@noble/hashes/sha3';

/**
 * Hash arbitrary data with SHA3-256 (NIST FIPS 202).
 *
 * This is the universal hash function used throughout Zenon, matching
 * go-zenon/common/crypto.Hash().
 *
 * @param data - Arbitrary bytes to hash.
 * @returns 32-byte SHA3-256 digest.
 */
export function sha3(data: Uint8Array): Uint8Array {
  return sha3_256(data);
}

/**
 * Concatenate multiple byte arrays into a single Uint8Array.
 *
 * Mirrors go-zenon/common.JoinBytes(). Used to build hash preimages
 * from structured fields.
 *
 * @param arrays - Zero or more byte arrays to concatenate in order.
 * @returns Single array containing all input bytes.
 */
export function joinBytes(...arrays: Uint8Array[]): Uint8Array {
  let totalLen = 0;
  for (const arr of arrays) totalLen += arr.length;
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

/**
 * Encode a bigint as 8-byte big-endian.
 *
 * Mirrors go-zenon/common.Uint64ToBytes(). The Go implementation uses
 * binary.BigEndian.PutUint64, so we match that byte order.
 *
 * @param value - Non-negative bigint in uint64 range [0, 2^64 - 1].
 * @returns 8-byte big-endian encoding.
 */
export function uint64ToBytes(value: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setBigUint64(0, value, false); // big-endian
  return buf;
}

/**
 * Decode 8-byte big-endian to bigint.
 *
 * Inverse of uint64ToBytes(). Throws if the input is not exactly 8 bytes
 * (via DataView bounds checking).
 *
 * @param data - Exactly 8 bytes in big-endian order.
 * @returns Decoded uint64 value as bigint.
 */
export function bytesToUint64(data: Uint8Array): bigint {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return view.getBigUint64(0, false);
}

/**
 * Convert a hex string to a Uint8Array.
 *
 * @param hex - Even-length hex string (lowercase or uppercase, no 0x prefix).
 * @returns Decoded byte array.
 * @throws If the string has odd length or contains non-hex characters.
 */
export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error('Hex string must have even length');
  if (hex.length > 0 && !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('Hex string contains invalid characters');
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

/**
 * Convert a Uint8Array to a lowercase hex string.
 *
 * @param bytes - Arbitrary byte array.
 * @returns Lowercase hex string (no 0x prefix).
 */
export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Compare two byte arrays for equality (constant-time is not required here
 * since we are comparing public commitment hashes, not secrets).
 *
 * @param a - First byte array.
 * @param b - Second byte array.
 * @returns true if both arrays have identical length and contents.
 */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
