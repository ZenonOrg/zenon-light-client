/**
 * Momentum header verification.
 *
 * Implements the same verification logic as go-zenon:
 *   - ComputeHash: SHA3-256 of (version | chainId | prevHash | height | timestamp | H(data) | H(content) | changesHash)
 *   - Signature verification: Ed25519 over the computed hash bytes
 *   - Chain linkage: prevHash of momentum N+1 must equal hash of momentum N
 *
 * Reference: go-zenon/chain/nom/momentum.go — Momentum.ComputeHash()
 */

import { sha3, joinBytes, uint64ToBytes, bytesEqual, bytesToHex } from './hash.js';
import type { MomentumHeader, AccountHeader, VerificationResult, ChainVerificationResult, Hash } from './types.js';
import * as ed25519 from '@noble/ed25519';

// ---------------------------------------------------------------------------
// Content hashing — mirrors go-zenon MomentumContent.Hash()
// ---------------------------------------------------------------------------

/**
 * Serialize an AccountHeader to bytes: address(20) | height(8) | hash(32)
 *
 * Reference: go-zenon/common/types/account_header.go — AccountHeader.Bytes()
 * Order: Address.Bytes() | Uint64ToBytes(Height) | Hash.Bytes()
 */
export function accountHeaderBytes(header: AccountHeader): Uint8Array {
  return joinBytes(header.address, uint64ToBytes(header.height), header.hash);
}

/**
 * Compute content hash: SHA3-256 of all serialized account headers concatenated.
 *
 * Reference: go-zenon/chain/nom/momentum_content.go — MomentumContent.Hash()
 */
export function computeContentHash(content: AccountHeader[]): Uint8Array {
  if (content.length === 0) return sha3(new Uint8Array(0));
  const parts = content.map(accountHeaderBytes);
  return sha3(joinBytes(...parts));
}

// ---------------------------------------------------------------------------
// Momentum hash computation
// ---------------------------------------------------------------------------

/**
 * Compute the hash of a momentum header.
 *
 * Matches go-zenon/chain/nom/momentum.go — Momentum.ComputeHash():
 *   SHA3-256(version | chainIdentifier | previousHash | height | timestamp | H(data) | H(content) | changesHash)
 *
 * Note: H(data) = SHA3-256 of the raw data bytes, H(content) = content hash computed above.
 */
export function computeMomentumHash(m: MomentumHeader): Uint8Array {
  const dataHash = sha3(m.data);
  const contentHash = computeContentHash(m.content);

  return sha3(joinBytes(
    uint64ToBytes(m.version),
    uint64ToBytes(m.chainIdentifier),
    m.previousHash,
    uint64ToBytes(m.height),
    uint64ToBytes(m.timestamp),
    dataHash,
    contentHash,
    m.changesHash,
  ));
}

// ---------------------------------------------------------------------------
// Signature verification
// ---------------------------------------------------------------------------

/**
 * Verify the Ed25519 signature on a momentum header.
 *
 * The signature is over the 32-byte computed hash (not a message digest —
 * Ed25519 internally hashes with SHA-512 per RFC 8032).
 *
 * Uses verifyAsync because @noble/ed25519 v2 requires either an explicit
 * sha512Sync setup or the async variant which uses Web Crypto internally.
 *
 * @param m - Momentum header with publicKey and signature fields populated.
 * @returns true if the signature is valid for the declared hash.
 */
export async function verifySignature(m: MomentumHeader): Promise<boolean> {
  if (!m.publicKey || m.publicKey.length !== 32) return false;
  if (!m.signature || m.signature.length !== 64) return false;
  try {
    return await ed25519.verifyAsync(m.signature, m.hash, m.publicKey);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Full momentum verification
// ---------------------------------------------------------------------------

/**
 * Verify a single momentum header:
 *   1. Recompute the hash and check it matches the declared hash
 *   2. Verify the Ed25519 signature over the hash
 */
export async function verifyMomentum(m: MomentumHeader): Promise<VerificationResult> {
  // Step 1: verify hash
  const computed = computeMomentumHash(m);
  if (!bytesEqual(computed, m.hash)) {
    return {
      valid: false,
      error: `Hash mismatch at height ${m.height}: computed ${bytesToHex(computed)}, declared ${bytesToHex(m.hash)}`,
    };
  }

  // Step 2: verify signature
  const sigValid = await verifySignature(m);
  if (!sigValid) {
    return {
      valid: false,
      error: `Invalid signature at height ${m.height}`,
    };
  }

  return { valid: true };
}

/**
 * Verify a chain of momentum headers:
 *   1. Verify each individual momentum (hash + signature)
 *   2. Verify chain linkage (prevHash of N+1 === hash of N)
 *   3. Optionally verify the first momentum links to a known checkpoint
 *
 * Headers must be sorted ascending by height.
 */
export async function verifyMomentumChain(
  headers: MomentumHeader[],
  checkpoint?: { height: bigint; hash: Hash },
): Promise<ChainVerificationResult> {
  if (headers.length === 0) {
    return { valid: false, verifiedCount: 0, tipHeight: 0n, tipHash: new Uint8Array(32), errors: ['Empty header list'] };
  }

  const errors: string[] = [];
  let verifiedCount = 0;

  // Check checkpoint linkage
  if (checkpoint) {
    const first = headers[0];
    if (first.height === checkpoint.height) {
      if (!bytesEqual(first.hash, checkpoint.hash)) {
        errors.push(`First header hash does not match checkpoint at height ${checkpoint.height}`);
        return { valid: false, verifiedCount: 0, tipHeight: first.height, tipHash: first.hash, errors };
      }
    } else if (first.height === checkpoint.height + 1n) {
      if (!bytesEqual(first.previousHash, checkpoint.hash)) {
        errors.push(`First header prevHash does not link to checkpoint at height ${checkpoint.height}`);
        return { valid: false, verifiedCount: 0, tipHeight: first.height, tipHash: first.hash, errors };
      }
    } else {
      errors.push(`First header height ${first.height} does not follow checkpoint at height ${checkpoint.height}`);
      return { valid: false, verifiedCount: 0, tipHeight: first.height, tipHash: first.hash, errors };
    }
  }

  // Verify each header individually and check chain linkage.
  // Chain linkage is checked BEFORE incrementing verifiedCount so that
  // a momentum with valid hash+sig but broken linkage is not counted.
  for (let i = 0; i < headers.length; i++) {
    const h = headers[i];

    // Check chain linkage with previous header before verifying this one
    if (i > 0) {
      const prev = headers[i - 1];
      if (!bytesEqual(h.previousHash, prev.hash)) {
        errors.push(
          `Chain break at height ${h.height}: prevHash ${bytesToHex(h.previousHash)} !== previous hash ${bytesToHex(prev.hash)}`
        );
        break;
      }
      if (h.height !== prev.height + 1n) {
        errors.push(`Height gap at ${h.height}: expected ${prev.height + 1n}`);
        break;
      }
    }

    const result = await verifyMomentum(h);
    if (!result.valid) {
      errors.push(result.error!);
      break;
    }
    verifiedCount++;
  }

  const tip = headers[verifiedCount - 1] || headers[0];
  return {
    valid: errors.length === 0,
    verifiedCount,
    tipHeight: tip.height,
    tipHash: tip.hash,
    errors,
  };
}
