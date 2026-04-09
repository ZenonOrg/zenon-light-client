/**
 * Minimal JSON-RPC client for Zenon nodes.
 *
 * Supports both WebSocket (Node.js via `ws`, browser via native WebSocket)
 * and could be extended to HTTP. The light client only needs three RPC methods:
 *
 *   - ledger.getFrontierMomentum
 *   - ledger.getMomentumsByHeight(height, count)
 *   - ledger.getDetailedMomentumsByHeight(height, count)
 *
 * All data returned is verified locally — the RPC node is not trusted.
 */

import { hexToBytes } from './hash.js';
import type { MomentumHeader, AccountHeader } from './types.js';

// ---------------------------------------------------------------------------
// WebSocket abstraction
// ---------------------------------------------------------------------------

export interface WebSocketLike {
  send(data: string): void;
  close(): void;
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: string | ArrayBuffer }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onclose: ((ev: unknown) => void) | null;
  readyState: number;
}

export type WebSocketFactory = (url: string) => WebSocketLike;

// ---------------------------------------------------------------------------
// RPC Client
// ---------------------------------------------------------------------------

interface PendingRequest {
  resolve: (result: unknown) => void;
  reject: (err: Error) => void;
}

/**
 * Minimal JSON-RPC 2.0 client for Zenon nodes over WebSocket.
 *
 * Handles request/response correlation, timeouts, and automatic
 * cleanup on disconnect. All data returned is unverified — the
 * caller (ZenonLightClient) is responsible for cryptographic checks.
 */
export class ZenonRpc {
  private ws: WebSocketLike | null = null;
  private requestId = 0;
  private pending = new Map<number, PendingRequest>();
  private connected = false;
  private url: string;
  private wsFactory: WebSocketFactory;

  /**
   * @param url - WebSocket URL of the Zenon node (e.g., "wss://node.zenon.org:35998").
   * @param wsFactory - Optional factory to create WebSocket instances (required in Node.js).
   */
  constructor(url: string, wsFactory?: WebSocketFactory) {
    this.url = url;
    // Default: use the global WebSocket (browser) or require a factory (Node.js)
    this.wsFactory = wsFactory ?? ((u: string) => new WebSocket(u) as unknown as WebSocketLike);
  }

  /**
   * Open the WebSocket connection to the Zenon node.
   * Resolves when the connection is established; rejects on error.
   */
  async connect(): Promise<void> {
    return new Promise((resolve, reject) => {
      this.ws = this.wsFactory(this.url);
      this.ws.onopen = () => {
        this.connected = true;
        resolve();
      };
      this.ws.onerror = (ev) => {
        if (!this.connected) reject(new Error(`WebSocket error: ${ev}`));
      };
      this.ws.onclose = () => {
        this.connected = false;
        // Reject any pending requests
        for (const [id, req] of this.pending) {
          req.reject(new Error('WebSocket closed'));
          this.pending.delete(id);
        }
      };
      this.ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(typeof ev.data === 'string' ? ev.data : new TextDecoder().decode(ev.data as ArrayBuffer));
          const pending = this.pending.get(msg.id);
          if (pending) {
            this.pending.delete(msg.id);
            if (msg.error) {
              pending.reject(new Error(`RPC error: ${msg.error.message || JSON.stringify(msg.error)}`));
            } else {
              pending.resolve(msg.result);
            }
          }
        } catch (err) {
          // Ignore malformed messages
        }
      };
    });
  }

  /** Disconnect from the node. */
  disconnect(): void {
    if (this.ws) {
      this.ws.close();
      this.ws = null;
      this.connected = false;
    }
  }

  /**
   * Send a JSON-RPC 2.0 request and await the response.
   *
   * @param method - RPC method name (e.g., "ledger.getFrontierMomentum").
   * @param params - Positional parameters for the method.
   * @returns The `result` field from the JSON-RPC response.
   * @throws On timeout (30s), connection loss, or RPC-level error.
   */
  private async call(method: string, params: unknown[] = []): Promise<unknown> {
    if (!this.ws || !this.connected) {
      throw new Error('Not connected');
    }
    const id = ++this.requestId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws!.send(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
      // Timeout after 30 seconds
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`RPC timeout for ${method}`));
        }
      }, 30_000);
    });
  }

  /** Fetch the latest (frontier) momentum header from the node. */
  async getFrontierMomentum(): Promise<MomentumHeader> {
    const raw = await this.call('ledger.getFrontierMomentum') as Record<string, unknown>;
    return parseMomentumRpc(raw);
  }

  /**
   * Fetch a batch of momentum headers starting from a given height.
   *
   * @param height - Starting momentum height (inclusive).
   * @param count - Maximum number of headers to return.
   */
  async getMomentumsByHeight(height: bigint, count: number): Promise<MomentumHeader[]> {
    const raw = await this.call('ledger.getMomentumsByHeight', [Number(height), count]) as Record<string, unknown>;
    const list = (raw as { list?: unknown[] }).list ?? [];
    return list.map((m) => parseMomentumRpc(m as Record<string, unknown>));
  }

  /**
   * Fetch detailed momentums (momentum + account blocks) starting from a given height.
   *
   * @param height - Starting momentum height (inclusive).
   * @param count - Maximum number of entries to return.
   */
  async getDetailedMomentumsByHeight(height: bigint, count: number): Promise<{
    momentum: MomentumHeader;
    accountBlocks: unknown[];
  }[]> {
    const raw = await this.call('ledger.getDetailedMomentumsByHeight', [Number(height), count]) as Record<string, unknown>;
    const list = (raw as { list?: unknown[] }).list ?? [];
    return list.map((item: unknown) => {
      const d = item as Record<string, unknown>;
      return {
        momentum: parseMomentumRpc(d.momentum as Record<string, unknown>),
        accountBlocks: (d.blocks ?? []) as unknown[],
      };
    });
  }
}

// ---------------------------------------------------------------------------
// RPC response parsing
// ---------------------------------------------------------------------------

/**
 * Parse a momentum from JSON-RPC response into our typed MomentumHeader.
 *
 * The RPC returns hex strings for hashes/keys/signatures and numbers for
 * version/height/timestamp.
 */
function parseMomentumRpc(raw: Record<string, unknown>): MomentumHeader {
  const content = parseContent(raw.content as unknown[]);

  return {
    version: BigInt(raw.version as number | string),
    chainIdentifier: BigInt(raw.chainIdentifier as number | string),
    hash: hexToBytes(raw.hash as string),
    previousHash: hexToBytes(raw.previousHash as string),
    height: BigInt(raw.height as number | string),
    timestamp: BigInt(raw.timestamp as number | string),
    data: raw.data ? hexToBytes(raw.data as string) : new Uint8Array(0),
    content,
    changesHash: hexToBytes(raw.changesHash as string),
    publicKey: raw.publicKey ? hexToBytes(raw.publicKey as string) : new Uint8Array(0),
    signature: raw.signature ? hexToBytes(raw.signature as string) : new Uint8Array(0),
  };
}

function parseContent(raw: unknown[] | null | undefined): AccountHeader[] {
  if (!raw || !Array.isArray(raw)) return [];
  return raw.map((item: unknown) => {
    const h = item as Record<string, unknown>;
    return {
      address: hexToBytes(h.address as string),
      hash: hexToBytes(h.hash as string),
      height: BigInt(h.height as number | string),
    };
  });
}
