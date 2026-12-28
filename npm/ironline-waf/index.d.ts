import type { IncomingMessage, ServerResponse } from 'node:http';

export interface WafOptions {
  port?: number;
  socketPath?: string;
  timeout?: number;
  staticPrefixes?: readonly string[];
  getPeer?: (request: IncomingMessage) => string | undefined;
  getBody?: (request: IncomingMessage) => Buffer | undefined;
}

export function ironlineWaf(options?: WafOptions):
  (request: IncomingMessage, response: ServerResponse, next: () => void) => Promise<void>;

export interface Indicator {
  direction: 'in' | 'out';
  rule: string;
  reporters: number;
  expires: number;
  ttl: number;
}

export interface SubnetIndicator {
  cidr: string;
  direction: 'in';
  reporters: number;
  expires: number;
  ttl: number;
}

export interface IntelClient {
  checkIP(ip: string): Promise<{ ip: string; malicious: boolean; indicators: Indicator[]; subnets: SubnetIndicator[] }>;
  getFeed(options?: { direction?: 'in' | 'out' | 'all'; limit?: number }):
    Promise<{ generated_at: number; count: number; indicators: (Indicator & { ip: string })[]; subnets: SubnetIndicator[] }>;
}

export function createIntelClient(options: { apiKey: string; baseUrl?: string | URL }): IntelClient;
