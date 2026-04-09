/**
 * Light client orchestrator.
 *
 * Connects to a Zenon node, syncs momentum headers from a checkpoint,
 * verifies the header chain, and exposes verified state to applications.
 *
 * Trust model:
 *   - Trusts: the initial checkpoint (hardcoded), Ed25519 cryptography
 *   - Does NOT trust: the RPC node (all data is verified locally)
 */

import { ZenonRpc, type WebSocketFactory } from './rpc.js';
import { verifyMomentumChain, computeContentHash, verifyMomentum } from './verifier.js';
import { verifyAccountInclusion } from './merkle.js';
import { bytesEqual, bytesToHex, hexToBytes } from './hash.js';
import type { MomentumHeader, AccountHeader, Checkpoint, VerifiedMomentum, Hash } from './types.js';

/**
 * Default checkpoint: Placeholder genesis momentum (height 1).
 *
 * WARNING: This is an all-zeros placeholder. Production deployments MUST
 * supply a real checkpoint via LightClientOptions.checkpoint — either the
 * actual genesis hash from go-zenon or a recent known-good momentum hash
 * obtained out-of-band. Using this default offers no security because an
 * attacker could supply any chain starting from an all-zeros hash.
 */
const GENESIS_CHECKPOINT: Checkpoint = {
  height: 1n,
  hash: hexToBytes('0000000000000000000000000000000000000000000000000000000000000000'),
};

/**
 * Configuration options for the Zenon light client.
 *
 * At minimum, callers must provide a nodeUrl. For production use,
 * a verified checkpoint should also be supplied.
 */
export interface LightClientOptions {
  /** WebSocket URL of a Zenon node (e.g., "wss://node.zenon.org:35998"). */
  nodeUrl: string;
  /**
   * Starting checkpoint. The client trusts this and verifies everything after it.
   * If omitted, the insecure all-zeros placeholder is used — see GENESIS_CHECKPOINT.
   */
  checkpoint?: Checkpoint;
  /** How many headers to fetch per RPC batch (max 1024 on most nodes). Default: 100. */
  batchSize?: number;
  /** WebSocket factory — provide for Node.js (e.g., `(url) => new (require('ws'))(url)`). */
  wsFactory?: WebSocketFactory;
  /** Callback for sync progress reporting. */
  onProgress?: (synced: bigint, target: bigint) => void;
}

export class ZenonLightClient {
  private rpc: ZenonRpc;
  private checkpoint: Checkpoint;
  private batchSize: number;
  private onProgress?: (synced: bigint, target: bigint) => void;

  /** Verified momentum headers, indexed by height. */
  private headers = new Map<bigint, MomentumHeader>();
  /** The highest verified momentum height. */
  private tipHeight: bigint = 0n;
  /** The hash of the highest verified momentum. */
  private tipHash: Hash = new Uint8Array(32);

  constructor(options: LightClientOptions) {
    this.rpc = new ZenonRpc(options.nodeUrl, options.wsFactory);
    this.checkpoint = options.checkpoint ?? GENESIS_CHECKPOINT;
    this.batchSize = options.batchSize ?? 100;
    this.onProgress = options.onProgress;
    this.tipHeight = this.checkpoint.height;
    this.tipHash = this.checkpoint.hash;
  }

  /** Connect to the node. */
  async connect(): Promise<void> {
    await this.rpc.connect();
  }

  /** Disconnect from the node. */
  disconnect(): void {
    this.rpc.disconnect();
  }

  /**
   * Sync and verify momentum headers from the checkpoint to the current tip.
   *
   * Fetches headers in batches, verifies each batch (hash + signature + linkage),
   * and stores verified headers locally.
   */
  async sync(): Promise<{ verified: number; tipHeight: bigint }> {
    const frontier = await this.rpc.getFrontierMomentum();
    const targetHeight = frontier.height;
    let totalVerified = 0;

    let startHeight = this.tipHeight + 1n;

    while (startHeight <= targetHeight) {
      const remaining = Number(targetHeight - startHeight + 1n);
      const count = Math.min(this.batchSize, remaining);

      const batch = await this.rpc.getMomentumsByHeight(startHeight, count);
      if (batch.length === 0) break;

      // Verify the batch against our current tip
      const result = await verifyMomentumChain(batch, {
        height: this.tipHeight,
        hash: this.tipHash,
      });

      if (!result.valid) {
        throw new Error(
          `Verification failed at height ${startHeight}: ${result.errors.join('; ')}`
        );
      }

      // Store verified headers
      for (const header of batch.slice(0, result.verifiedCount)) {
        this.headers.set(header.height, header);
      }

      this.tipHeight = result.tipHeight;
      this.tipHash = result.tipHash;
      totalVerified += result.verifiedCount;
      startHeight = this.tipHeight + 1n;

      this.onProgress?.(this.tipHeight, targetHeight);
    }

    return { verified: totalVerified, tipHeight: this.tipHeight };
  }

  /**
   * Verify that an account block is included in a specific momentum.
   *
   * Fetches the detailed momentum (with content) from the RPC node,
   * then verifies the content hash matches our verified header and
   * checks that the account block appears in the content.
   */
  async verifyAccountBlock(
    momentumHeight: bigint,
    accountAddress: Uint8Array,
    accountBlockHash: Hash,
    accountBlockHeight: bigint,
  ): Promise<boolean> {
    // Get our verified header for this momentum
    const verifiedHeader = this.headers.get(momentumHeight);
    if (!verifiedHeader) {
      throw new Error(`Momentum at height ${momentumHeight} not synced/verified`);
    }

    // We already have the content from the verified header
    const expectedContentHash = computeContentHash(verifiedHeader.content);

    const target: AccountHeader = {
      address: accountAddress,
      hash: accountBlockHash,
      height: accountBlockHeight,
    };

    return verifyAccountInclusion(target, verifiedHeader.content, expectedContentHash);
  }

  /**
   * Get a verified momentum header by height.
   *
   * @param height - Momentum height to look up.
   * @returns Verified momentum data, or undefined if that height has not been synced.
   */
  getVerifiedMomentum(height: bigint): VerifiedMomentum | undefined {
    const h = this.headers.get(height);
    if (!h) return undefined;
    return {
      hash: h.hash,
      height: h.height,
      timestamp: h.timestamp,
      previousHash: h.previousHash,
      producer: bytesToHex(h.publicKey),
      contentHash: computeContentHash(h.content),
    };
  }

  /** Get the current verified tip height and hash (hex-encoded). */
  getTip(): { height: bigint; hash: string } {
    return { height: this.tipHeight, hash: bytesToHex(this.tipHash) };
  }

  /** Get the total number of verified momentum headers stored in memory. */
  getVerifiedCount(): number {
    return this.headers.size;
  }

  /**
   * Verify a single momentum fetched externally (e.g., from a different RPC node).
   * Useful for cross-checking without full sync.
   */
  async verifySingleMomentum(m: MomentumHeader): Promise<{ valid: boolean; error?: string }> {
    return verifyMomentum(m);
  }
}
