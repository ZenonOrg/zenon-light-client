/**
 * Zenon Light Client — Browser-native momentum header verification.
 *
 * Verifies Zenon momentum headers without trusting an RPC server.
 * Uses @noble/hashes (SHA3-256) and @noble/ed25519 for all cryptography.
 */

export { ZenonLightClient, type LightClientOptions } from './client.js';
export { ZenonRpc, type WebSocketFactory, type WebSocketLike } from './rpc.js';
export {
  computeMomentumHash,
  computeContentHash,
  accountHeaderBytes,
  verifySignature,
  verifyMomentum,
  verifyMomentumChain,
} from './verifier.js';
export {
  verifyAccountInclusion,
  verifyContentHash,
  computeDataHash,
} from './merkle.js';
export {
  sha3,
  joinBytes,
  uint64ToBytes,
  bytesToUint64,
  hexToBytes,
  bytesToHex,
  bytesEqual,
} from './hash.js';
export type {
  Hash,
  MomentumHeader,
  AccountHeader,
  VerifiedMomentum,
  Checkpoint,
  VerificationResult,
  ChainVerificationResult,
} from './types.js';
