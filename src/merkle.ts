/**
 * Merkle / content proof verification for account block inclusion.
 *
 * In Zenon, momentum content is a sorted list of AccountHeaders. To verify
 * that a specific account block was included in a momentum, the light client:
 *
 *   1. Receives the full content list (or a proof) from the RPC node
 *   2. Recomputes the content hash
 *   3. Compares against the content hash committed in the verified momentum
 *
 * This is simpler than a traditional Merkle tree because the content is
 * a flat sorted list hashed as a single blob. For small content sets (typical
 * for momentums), this is efficient. Future protocol versions may add proper
 * Merkle proofs for larger content sets.
 *
 * Reference: go-zenon/chain/nom/momentum_content.go
 */

import { sha3, joinBytes, uint64ToBytes, bytesEqual, bytesToHex } from './hash.js';
import type { AccountHeader, MomentumHeader, Hash } from './types.js';
import { accountHeaderBytes, computeContentHash } from './verifier.js';

/**
 * Verify that a specific account block (identified by address + hash + height)
 * is included in a momentum's content.
 *
 * @param target - The account header to find
 * @param content - The full momentum content (sorted account headers)
 * @param expectedContentHash - The content hash from the verified momentum
 * @returns true if the target is found and the content hash matches
 */
export function verifyAccountInclusion(
  target: AccountHeader,
  content: AccountHeader[],
  expectedContentHash: Hash,
): boolean {
  // Step 1: Recompute content hash and verify it matches
  const computed = computeContentHash(content);
  if (!bytesEqual(computed, expectedContentHash)) {
    return false;
  }

  // Step 2: Check that the target appears in the content
  const targetBytes = accountHeaderBytes(target);
  for (const header of content) {
    if (bytesEqual(accountHeaderBytes(header), targetBytes)) {
      return true;
    }
  }

  return false;
}

/**
 * Compute the content hash for a momentum and compare against the expected hash.
 * This is useful when you have a verified momentum and want to check
 * that the content the RPC node provided is authentic.
 */
export function verifyContentHash(content: AccountHeader[], expectedHash: Hash): boolean {
  const computed = computeContentHash(content);
  return bytesEqual(computed, expectedHash);
}

/**
 * Compute the hash of a data field. Momentums include H(data) in their hash.
 * This can be used to verify the data field returned by an RPC node.
 */
export function computeDataHash(data: Uint8Array): Uint8Array {
  return sha3(data);
}
