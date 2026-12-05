// Minimal protobuf wire format reader: bounded varints, length checked fields, a field cap.
// Schema knowledge lives in the callers; this only splits a message into numbered fields.

import { ParseError } from '../util.js';

export interface PbField { no: number; wire: number; /** varint or fixed value */ n?: number; big?: bigint; /** length delimited payload */ bytes?: Uint8Array; offset: number }

export function readVarint(b: Uint8Array, p: number, end: number): { v: bigint; p: number } {
  let v = 0n, shift = 0n;
  for (let i = 0; i < 10; i++) {
    if (p >= end) throw new ParseError('truncated varint', p);
    const c = b[p++] as number;
    v |= BigInt(c & 0x7f) << shift;
    if (!(c & 0x80)) return { v: v & 0xffffffffffffffffn, p };
    shift += 7n;
  }
  throw new ParseError('varint longer than 10 bytes', p);
}

/** Split one message into fields. `base` is the absolute file offset of b[start], for evidence. */
export function pbFields(b: Uint8Array, start = 0, end = b.length, base = 0, maxFields = 1_000_000): PbField[] {
  const out: PbField[] = [];
  let p = start;
  while (p < end) {
    if (out.length >= maxFields) throw new ParseError(`more than ${maxFields} protobuf fields`, base + p);
    const at = p;
    const k = readVarint(b, p, end); p = k.p;
    const no = Number(k.v >> 3n), wire = Number(k.v & 7n);
    if (no === 0) throw new ParseError('protobuf field number 0', base + at);
    if (wire === 0) {
      const r = readVarint(b, p, end); p = r.p;
      out.push({ no, wire, big: r.v, n: r.v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(r.v) : undefined, offset: base + at });
    } else if (wire === 1) {
      if (p + 8 > end) throw new ParseError('truncated fixed64', base + p);
      const dv = new DataView(b.buffer, b.byteOffset + p, 8);
      const big = dv.getBigUint64(0, true);
      out.push({ no, wire, big, n: big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : undefined, offset: base + at });
      p += 8;
    } else if (wire === 2) {
      const r = readVarint(b, p, end); p = r.p;
      if (r.v > BigInt(end - p)) throw new ParseError('length delimited field runs past its message', base + at);
      const n = Number(r.v);
      out.push({ no, wire, bytes: b.subarray(p, p + n), offset: base + p });
      p += n;
    } else if (wire === 5) {
      if (p + 4 > end) throw new ParseError('truncated fixed32', base + p);
      const n = new DataView(b.buffer, b.byteOffset + p, 4).getUint32(0, true);
      out.push({ no, wire, n, big: BigInt(n), offset: base + at });
      p += 4;
    } else throw new ParseError(`unsupported protobuf wire type ${wire}`, base + at);
  }
  return out;
}

/** Helpers over a field list. */
export class PbMsg {
  constructor(readonly fields: PbField[], readonly offset: number) {}
  static parse(b: Uint8Array, base: number, maxFields?: number): PbMsg { return new PbMsg(pbFields(b, 0, b.length, base, maxFields), base); }
  all(no: number): PbField[] { return this.fields.filter((f) => f.no === no); }
  first(no: number): PbField | undefined { return this.fields.find((f) => f.no === no); }
  num(no: number): number | undefined { const f = this.first(no); return f?.n ?? (f?.big !== undefined ? Number(f.big) : undefined); }
  bool(no: number): boolean | undefined { const f = this.first(no); return f ? f.big !== 0n : undefined; }
  str(no: number): string | undefined { const f = this.first(no); return f?.bytes ? new TextDecoder().decode(f.bytes) : undefined; }
  bytes(no: number): Uint8Array | undefined { return this.first(no)?.bytes; }
  msg(no: number): PbMsg | undefined { const f = this.first(no); return f?.bytes ? PbMsg.parse(f.bytes, f.offset) : undefined; }
  msgs(no: number, max = 1_000_000): PbMsg[] { return this.all(no).slice(0, max).filter((f) => f.bytes).map((f) => PbMsg.parse(f.bytes!, f.offset)); }
  strs(no: number): string[] { return this.all(no).filter((f) => f.bytes).map((f) => new TextDecoder().decode(f.bytes)); }
}
