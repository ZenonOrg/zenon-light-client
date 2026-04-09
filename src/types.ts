/**
 * Core types for Zenon light client.
 *
 * These mirror the structures in go-zenon/chain/nom/ and go-zenon/common/types/.
 * All hashes are 32-byte Uint8Arrays. Heights and timestamps are bigints to
 * match the uint64 representation in the Go code.
 */

/** 32-byte hash, hex-encoded when serialized to JSON. */
export type Hash = Uint8Array;

/** Account header included in momentum content. */
export interface AccountHeader {
  /** 20-byte address (1 prefix byte + 19 core bytes) */
  address: Uint8Array;
  /** Block hash */
  hash: Hash;
  /** Block height */
  height: bigint;
}

/** Momentum header as returned by the Zenon RPC node. */
export interface MomentumHeader {
  version: bigint;
  chainIdentifier: bigint;
  hash: Hash;
  previousHash: Hash;
  height: bigint;
  timestamp: bigint;
  data: Uint8Array;
  content: AccountHeader[];
  changesHash: Hash;
  publicKey: Uint8Array;
  signature: Uint8Array;
}

/** Subset of MomentumHeader with producer address derived from publicKey. */
export interface VerifiedMomentum {
  hash: Hash;
  height: bigint;
  timestamp: bigint;
  previousHash: Hash;
  producer: string;
  contentHash: Hash;
}

/** A stored checkpoint: a known-good momentum hash at a given height. */
export interface Checkpoint {
  height: bigint;
  hash: Hash;
}

/** Result of verifying a single momentum. */
export interface VerificationResult {
  valid: boolean;
  error?: string;
}

/** Result of verifying a chain of momentums. */
export interface ChainVerificationResult {
  valid: boolean;
  verifiedCount: number;
  tipHeight: bigint;
  tipHash: Hash;
  errors: string[];
}
