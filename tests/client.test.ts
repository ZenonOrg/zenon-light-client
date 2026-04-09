/**
 * Tests for the ZenonLightClient class.
 *
 * Uses a mock WebSocket to test the client without a real node.
 */

import { describe, it, expect } from 'vitest';
import { ZenonLightClient } from '../src/client.js';
import { bytesToHex } from '../src/hash.js';

describe('ZenonLightClient', () => {
  it('initializes with default checkpoint', () => {
    const client = new ZenonLightClient({
      nodeUrl: 'wss://localhost:35998',
    });

    const tip = client.getTip();
    expect(tip.height).toBe(1n);
    // Default checkpoint is all-zeros
    expect(tip.hash).toBe('0000000000000000000000000000000000000000000000000000000000000000');
  });

  it('initializes with custom checkpoint', () => {
    const checkpointHash = new Uint8Array(32).fill(0xAB);
    const client = new ZenonLightClient({
      nodeUrl: 'wss://localhost:35998',
      checkpoint: { height: 1000n, hash: checkpointHash },
    });

    const tip = client.getTip();
    expect(tip.height).toBe(1000n);
    expect(tip.hash).toBe(bytesToHex(checkpointHash));
  });

  it('getVerifiedCount returns 0 before sync', () => {
    const client = new ZenonLightClient({
      nodeUrl: 'wss://localhost:35998',
    });
    expect(client.getVerifiedCount()).toBe(0);
  });

  it('getVerifiedMomentum returns undefined for unsynced height', () => {
    const client = new ZenonLightClient({
      nodeUrl: 'wss://localhost:35998',
    });
    expect(client.getVerifiedMomentum(1n)).toBeUndefined();
    expect(client.getVerifiedMomentum(999n)).toBeUndefined();
  });

  it('verifyAccountBlock throws for unsynced momentum', async () => {
    const client = new ZenonLightClient({
      nodeUrl: 'wss://localhost:35998',
    });
    await expect(
      client.verifyAccountBlock(1n, new Uint8Array(20), new Uint8Array(32), 1n)
    ).rejects.toThrow('not synced/verified');
  });

  it('disconnect is safe to call without connect', () => {
    const client = new ZenonLightClient({
      nodeUrl: 'wss://localhost:35998',
    });
    // Should not throw
    client.disconnect();
  });
});
