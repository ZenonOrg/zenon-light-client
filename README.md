# Zenon Light Client

Browser-native light client for Zenon Network of Momentum. Verifies momentum headers locally without trusting an RPC server.

## What It Does

This library connects to a Zenon node over WebSocket, downloads momentum headers, and verifies them cryptographically:

- **Hash verification**: Recomputes each momentum hash using SHA3-256 and verifies it matches the declared hash (same algorithm as go-zenon)
- **Signature verification**: Verifies the Ed25519 signature from the producing Pillar
- **Chain linkage**: Verifies that each momentum's `previousHash` matches the preceding momentum's hash
- **Account block inclusion**: Verifies that a specific account block is included in a verified momentum's content

## Trust Model

The light client **trusts**:
- The initial checkpoint (a known-good momentum hash at a known height)
- Ed25519 cryptography and SHA3-256 hash functions

The light client **does NOT trust**:
- The RPC node (all data received is verified locally)
- Any centralized service

This is "trust-minimized" verification. The only trust assumption is the checkpoint, which can be hardcoded from a known block explorer or verified independently.

## Installation

```bash
npm install zenon-light-client
```

## Usage

### Browser

```typescript
import { ZenonLightClient, hexToBytes } from 'zenon-light-client';

const client = new ZenonLightClient({
  nodeUrl: 'wss://my.hc1node.com:35998',
  checkpoint: {
    height: 1000000n,
    hash: hexToBytes('your_known_good_momentum_hash_hex'),
  },
  onProgress: (synced, target) => {
    console.log(`Synced ${synced}/${target}`);
  },
});

await client.connect();
const { verified, tipHeight } = await client.sync();
console.log(`Verified ${verified} momentums, tip at height ${tipHeight}`);

// Verify an account block is included in a specific momentum
const included = await client.verifyAccountBlock(
  1000005n,          // momentum height
  addressBytes,      // 20-byte address
  blockHashBytes,    // 32-byte block hash
  42n,               // account block height
);
console.log('Account block verified:', included);

client.disconnect();
```

### Node.js

```typescript
import { ZenonLightClient, hexToBytes } from 'zenon-light-client';
import WebSocket from 'ws';

const client = new ZenonLightClient({
  nodeUrl: 'wss://my.hc1node.com:35998',
  checkpoint: {
    height: 1000000n,
    hash: hexToBytes('your_known_good_momentum_hash_hex'),
  },
  wsFactory: (url) => new WebSocket(url) as any,
});

await client.connect();
await client.sync();
```

### Standalone Verification

```typescript
import { computeMomentumHash, verifyMomentum, bytesEqual } from 'zenon-light-client';
import type { MomentumHeader } from 'zenon-light-client';

// Verify a single momentum header
const result = await verifyMomentum(header);
if (result.valid) {
  console.log('Momentum is valid');
} else {
  console.log('Verification failed:', result.error);
}

// Recompute a hash manually
const hash = computeMomentumHash(header);
console.log('Computed hash matches:', bytesEqual(hash, header.hash));
```

## How Verification Works

Zenon momentum headers contain these fields relevant to verification:

| Field | Description |
|-------|-------------|
| `version` | Protocol version (uint64) |
| `chainIdentifier` | Chain ID (uint64) |
| `previousHash` | Hash of the previous momentum (32 bytes) |
| `height` | Sequential momentum height (uint64) |
| `timestamp` | Unix timestamp (uint64) |
| `data` | Arbitrary data (variable length) |
| `content` | List of account headers included in this momentum |
| `changesHash` | Hash of state changes (32 bytes) |
| `publicKey` | Ed25519 public key of the producing Pillar (32 bytes) |
| `signature` | Ed25519 signature over the hash (64 bytes) |

The **momentum hash** is computed as:

```
SHA3-256(version || chainId || previousHash || height || timestamp || SHA3-256(data) || SHA3-256(content) || changesHash)
```

The **signature** is Ed25519 over the 32-byte computed hash.

This matches the implementation in [go-zenon/chain/nom/momentum.go](https://github.com/zenon-network/go-zenon/blob/master/chain/nom/momentum.go).

## Cryptographic Libraries

Uses audited, browser-native libraries with no WASM dependencies:

- [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) for SHA3-256
- [`@noble/ed25519`](https://github.com/paulmillr/noble-ed25519) for Ed25519 signature verification

Both by Paul Miller, widely used and audited.

## Project Structure

```
src/
  hash.ts       - SHA3-256 hashing, byte utilities
  types.ts      - TypeScript type definitions
  verifier.ts   - Momentum hash computation and signature verification
  merkle.ts     - Account block inclusion proof verification
  rpc.ts        - Minimal WebSocket JSON-RPC client
  client.ts     - Light client orchestrator (sync + verify)
  index.ts      - Main exports
tests/
  verifier.test.ts  - Hash computation and chain verification tests
  merkle.test.ts    - Account inclusion proof tests
```

## Building

```bash
npm install
npm run build      # Compiles to dist/esm (ESM) and dist/cjs (CJS)
npm test           # Runs tests with vitest
```

## License

MIT
