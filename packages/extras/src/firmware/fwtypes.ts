// Shared shapes for the firmware pack: every parser can render itself as a tree of nodes with
// byte evidence, so the CLI, MCP tools and the web app show one consistent view.

export type FwStatus = 'ok' | 'bad' | 'unknown';

export interface FwNode {
  /** short human label, for example "kernel" or "Volume 8C8CE578-..." */
  label: string;
  /** machine kind, for example "android-boot.kernel" or "uefi.file" */
  kind: string;
  /** offset in the input file. Absent when the node lives inside decompressed data. */
  offset?: number;
  size?: number;
  /** offset inside the decompressed stream, with the file offset of the compressed container */
  inner?: { offset: number; container: number };
  /** one line summary */
  detail?: string;
  /** result of a checksum, digest or signature check on this node */
  status?: FwStatus;
  props?: Record<string, string | number | boolean | null>;
  children?: FwNode[];
}

export interface FwTree {
  /** detected container kind */
  format: string;
  /** one line description of the whole file */
  summary: string;
  root: FwNode;
  /** number of nodes in the tree (capped) */
  nodes: number;
  /** checks that failed, as short sentences with offsets */
  problems: { message: string; offset?: number; severity: 'info' | 'low' | 'medium' | 'high' }[];
  /** true when a node, entry or size cap cut the tree short */
  truncated: boolean;
}

/** Bounded node budget shared by one tree build. */
export class NodeBudget {
  used = 0;
  truncated = false;
  constructor(readonly max = 20000) {}
  take(): boolean { if (this.used >= this.max) { this.truncated = true; return false; } this.used++; return true; }
}

export const hx = (n: number | bigint): string => '0x' + n.toString(16);

export function countNodes(n: FwNode): number { let c = 1; for (const k of n.children ?? []) c += countNodes(k); return c; }
