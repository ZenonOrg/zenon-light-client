/**
 * SHA3-256 hashing utilities matching go-zenon/common/crypto.Hash().
 *
 * Zenon uses SHA3-256 (Keccak standardized, NIST FIPS 202) for all hashing.
 * We use @noble/hashes which is audited and browser-native (no WASM).
 */

import { sha3_256 } from '@noble/hashes/sha3';

/** Hash arbitrary data with SHA3-256, returning a 32-byte Uint8Array. */
export function sha3(data: Uint8Array): Uint8Array {
  return sha3_256(data);
}

/** Concatenate multiple byte arrays (mirrors go-zenon common.JoinBytes). */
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

/** Encode a bigint as 8-byte big-endian (mirrors go-zenon common.Uint64ToBytes). */
export function uint64ToBytes(value: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setBigUint64(0, value, false); // big-endian
  return buf;
}

/** Decode 8-byte big-endian to bigint. */
export function bytesToUint64(data: Uint8Array): bigint {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return view.getBigUint64(0, false);
}

/** Convert hex string to Uint8Array. */
export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error('Hex string must have even length');
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

/** Convert Uint8Array to hex string. */
export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, '0');
  }
  return hex;
}

/** Compare two byte arrays for equality. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
