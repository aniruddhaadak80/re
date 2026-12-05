// LZMA (LZMA1, "lzma alone" container) decoder and the x86 BCJ filter, written from the
// published LZMA format description. Used for UEFI LZMA custom decompress sections and any
// other .lzma stream. Pure TypeScript, bounded: the output never grows past maxOut, the
// literal coder is capped at lc+lp <= 12 and every back reference is range checked.

import { ParseError } from '../util.js';

const PROB_INIT = 1024;

class RangeDecoder {
  range = 0xffffffff;
  code = 0;
  pos: number;
  constructor(private readonly b: Uint8Array, start: number, readonly end: number) {
    if (start + 5 > end) throw new ParseError('LZMA stream too short', start);
    if (b[start] !== 0) throw new ParseError('LZMA range coder must start with a zero byte', start);
    this.pos = start + 1;
    for (let i = 0; i < 4; i++) this.code = ((this.code << 8) | this.next()) >>> 0;
    if (this.code === this.range) throw new ParseError('corrupt LZMA range coder state', start);
  }
  private next(): number {
    // reading past the end feeds zeros; the decoder then fails on its own consistency checks
    return this.pos < this.end ? (this.b[this.pos++] as number) : (this.pos++, 0);
  }
  get overrun(): boolean { return this.pos > this.end + 8; }
  private norm(): void {
    if (this.range < 0x1000000) {
      this.range = (this.range << 8) >>> 0;
      this.code = ((this.code << 8) | this.next()) >>> 0;
    }
  }
  bit(p: Uint16Array, i: number): number {
    const prob = p[i] as number;
    const bound = (this.range >>> 11) * prob;
    let r: number;
    if (this.code < bound) {
      this.range = bound;
      p[i] = prob + ((2048 - prob) >>> 5);
      r = 0;
    } else {
      this.range = (this.range - bound) >>> 0;
      this.code = (this.code - bound) >>> 0;
      p[i] = prob - (prob >>> 5);
      r = 1;
    }
    this.norm();
    return r;
  }
  direct(n: number): number {
    let res = 0;
    for (let i = 0; i < n; i++) {
      this.range = this.range >>> 1;
      let b = 0;
      if (this.code >= this.range) { this.code = (this.code - this.range) >>> 0; b = 1; }
      res = ((res << 1) | b) >>> 0;
      this.norm();
    }
    return res;
  }
  tree(p: Uint16Array, base: number, bits: number): number {
    let m = 1;
    for (let i = 0; i < bits; i++) m = (m << 1) + this.bit(p, base + m);
    return m - (1 << bits);
  }
  reverse(p: Uint16Array, base: number, bits: number): number {
    let m = 1, sym = 0;
    for (let i = 0; i < bits; i++) { const b = this.bit(p, base + m); m = (m << 1) + b; sym |= b << i; }
    return sym;
  }
}

class LenDecoder {
  readonly choice = new Uint16Array(2).fill(PROB_INIT);
  readonly low = new Uint16Array(16 << 3).fill(PROB_INIT);
  readonly mid = new Uint16Array(16 << 3).fill(PROB_INIT);
  readonly high = new Uint16Array(256).fill(PROB_INIT);
  decode(rc: RangeDecoder, posState: number): number {
    if (rc.bit(this.choice, 0) === 0) return rc.tree(this.low, posState << 3, 3);
    if (rc.bit(this.choice, 1) === 0) return 8 + rc.tree(this.mid, posState << 3, 3);
    return 16 + rc.tree(this.high, 0, 8);
  }
}

export interface LzmaHeader { lc: number; lp: number; pb: number; dictSize: number; unpackedSize: number | null; headerSize: number }

/** Read the 13 byte "lzma alone" header: properties byte, dictionary size, unpacked size (or all ones when unknown). */
export function lzmaHeader(b: Uint8Array, off = 0): LzmaHeader {
  if (off + 13 > b.length) throw new ParseError('LZMA header out of range', off);
  let d = b[off] as number;
  if (d >= 9 * 5 * 5) throw new ParseError('bad LZMA properties byte', off);
  const lc = d % 9; d = Math.floor(d / 9);
  const lp = d % 5; const pb = Math.floor(d / 5);
  const dv = new DataView(b.buffer, b.byteOffset + off, 13);
  const dictSize = dv.getUint32(1, true);
  const lo = dv.getUint32(5, true), hi = dv.getUint32(9, true);
  const unpackedSize = lo === 0xffffffff && hi === 0xffffffff ? null : hi > 0x1fffff ? Number.MAX_SAFE_INTEGER : hi * 0x100000000 + lo;
  return { lc, lp, pb, dictSize, unpackedSize, headerSize: 13 };
}

/**
 * Decode an "lzma alone" stream (13 byte header then the range coded data).
 * Stops at the declared size or at the end marker, and never outputs more than maxOut bytes.
 */
export function lzmaDecompress(b: Uint8Array, opts: { maxOut?: number; offset?: number; end?: number } = {}): Uint8Array {
  const off = opts.offset ?? 0;
  const end = Math.min(b.length, opts.end ?? b.length);
  const h = lzmaHeader(b, off);
  return lzmaDecodeRaw(b, off + 13, end, h.lc, h.lp, h.pb, h.unpackedSize, opts.maxOut ?? 64 << 20);
}

export function lzmaDecodeRaw(b: Uint8Array, start: number, end: number, lc: number, lp: number, pb: number, size: number | null, maxOut: number): Uint8Array {
  if (lc + lp > 12 || pb > 4) throw new ParseError('LZMA properties out of supported range');
  if (size !== null && size > maxOut) throw new ParseError(`LZMA unpacked size ${size} over the ${maxOut} byte cap`);
  const rc = new RangeDecoder(b, start, end);
  let out = new Uint8Array(size ?? Math.min(maxOut, Math.max(4096, (end - start) * 4)));
  let pos = 0;
  const target = size ?? maxOut;
  const lit = new Uint16Array(0x300 << (lc + lp)).fill(PROB_INIT);
  const isMatch = new Uint16Array(12 << 4).fill(PROB_INIT);
  const isRep = new Uint16Array(12).fill(PROB_INIT);
  const isRepG0 = new Uint16Array(12).fill(PROB_INIT);
  const isRepG1 = new Uint16Array(12).fill(PROB_INIT);
  const isRepG2 = new Uint16Array(12).fill(PROB_INIT);
  const isRep0Long = new Uint16Array(12 << 4).fill(PROB_INIT);
  const posSlot = new Uint16Array(4 << 6).fill(PROB_INIT);
  const posDec = new Uint16Array(1 + 114).fill(PROB_INIT);
  const align = new Uint16Array(16).fill(PROB_INIT);
  const lenDec = new LenDecoder();
  const repLenDec = new LenDecoder();
  const pbMask = (1 << pb) - 1, lpMask = (1 << lp) - 1;
  let state = 0, rep0 = 0, rep1 = 0, rep2 = 0, rep3 = 0;
  let ended = false;
  const grow = (need: number): void => {
    if (need <= out.length) return;
    if (need > maxOut) throw new ParseError(`LZMA output over the ${maxOut} byte cap`);
    const n = new Uint8Array(Math.min(maxOut, Math.max(need, out.length * 2)));
    n.set(out.subarray(0, pos));
    out = n;
  };
  while (pos < target) {
    if (rc.overrun) throw new ParseError('LZMA stream truncated');
    const posState = pos & pbMask;
    if (rc.bit(isMatch, (state << 4) + posState) === 0) {
      const prev = pos > 0 ? (out[pos - 1] as number) : 0;
      const base = 0x300 * (((pos & lpMask) << lc) + (prev >>> (8 - lc)));
      let sym = 1;
      if (state >= 7) {
        if (rep0 >= pos) throw new ParseError('LZMA match distance before the start of the output');
        let mb = out[pos - rep0 - 1] as number;
        while (sym < 0x100) {
          const mbit = (mb >>> 7) & 1;
          mb <<= 1;
          const bit = rc.bit(lit, base + ((1 + mbit) << 8) + sym);
          sym = (sym << 1) | bit;
          if (mbit !== bit) break;
        }
      }
      while (sym < 0x100) sym = (sym << 1) | rc.bit(lit, base + sym);
      grow(pos + 1);
      out[pos++] = sym - 0x100;
      state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
      continue;
    }
    let len: number;
    if (rc.bit(isRep, state) !== 0) {
      if (pos === 0) throw new ParseError('LZMA repeat match at the start of the output');
      if (rc.bit(isRepG0, state) === 0) {
        if (rc.bit(isRep0Long, (state << 4) + posState) === 0) {
          state = state < 7 ? 9 : 11;
          grow(pos + 1);
          out[pos] = out[pos - rep0 - 1] as number;
          pos++;
          continue;
        }
      } else {
        let dist: number;
        if (rc.bit(isRepG1, state) === 0) dist = rep1;
        else {
          if (rc.bit(isRepG2, state) === 0) dist = rep2;
          else { dist = rep3; rep3 = rep2; }
          rep2 = rep1;
        }
        rep1 = rep0; rep0 = dist;
      }
      len = repLenDec.decode(rc, posState);
      state = state < 7 ? 8 : 11;
    } else {
      rep3 = rep2; rep2 = rep1; rep1 = rep0;
      len = lenDec.decode(rc, posState);
      state = state < 7 ? 7 : 10;
      const lenState = len < 3 ? len : 3;
      const slot = rc.tree(posSlot, lenState << 6, 6);
      if (slot < 4) rep0 = slot;
      else {
        const nd = (slot >>> 1) - 1;
        let dist = ((2 | (slot & 1)) << nd) >>> 0;
        if (slot < 14) dist = (dist + rc.reverse(posDec, dist - slot, nd)) >>> 0;
        else {
          dist = (dist + ((rc.direct(nd - 4) << 4) >>> 0)) >>> 0;
          dist = (dist + rc.reverse(align, 0, 4)) >>> 0;
        }
        rep0 = dist;
      }
      if (rep0 === 0xffffffff) { ended = true; break; } // end marker
      if (rep0 >= pos) throw new ParseError('LZMA match distance before the start of the output');
    }
    len += 2;
    const n = Math.min(len, target - pos);
    grow(pos + n);
    for (let i = 0; i < n; i++, pos++) out[pos] = out[pos - rep0 - 1] as number;
  }
  if (rc.pos > end) throw new ParseError('LZMA stream truncated');
  if (size === null && !ended) throw new ParseError(`LZMA output over the ${maxOut} byte cap`);
  if (size !== null && pos !== size) throw new ParseError(`LZMA stream ended after ${pos} of ${size} bytes`);
  return out.subarray(0, pos);
}

/** Undo the x86 BCJ filter (relative CALL/JMP targets turned absolute by the encoder), in place. */
export function bcjX86Decode(data: Uint8Array, ip = 0): Uint8Array {
  const allowed = [1, 1, 1, 0, 1, 0, 0, 0];
  const bitNum = [0, 1, 2, 2, 3, 3, 3, 3];
  const ms = (x: number): boolean => x === 0 || x === 0xff;
  const size = data.length;
  if (size < 5) return data;
  ip = (ip + 5) >>> 0;
  let pos = 0;
  let prevPos = -1;
  let prevMask = 0;
  const limit = size - 4;
  for (;;) {
    while (pos < limit && ((data[pos] as number) & 0xfe) !== 0xe8) pos++;
    if (pos >= limit) break;
    const gap = pos - prevPos;
    if (gap > 3) prevMask = 0;
    else {
      prevMask = (prevMask << (gap - 1)) & 7;
      if (prevMask !== 0) {
        const b = data[pos + 4 - (bitNum[prevMask] as number)] as number;
        if (!allowed[prevMask] || ms(b)) { prevPos = pos; prevMask = ((prevMask << 1) & 7) | 1; pos++; continue; }
      }
    }
    prevPos = pos;
    if (ms(data[pos + 4] as number)) {
      let src = (((data[pos + 4] as number) << 24) | ((data[pos + 3] as number) << 16) | ((data[pos + 2] as number) << 8) | (data[pos + 1] as number)) >>> 0;
      let dest: number;
      for (;;) {
        dest = (src - ((ip + pos) >>> 0)) >>> 0;
        if (prevMask === 0) break;
        const index = (bitNum[prevMask] as number) * 8;
        const b = (dest >>> (24 - index)) & 0xff;
        if (!ms(b)) break;
        src = (dest ^ (2 ** (32 - index) - 1)) >>> 0;
      }
      data[pos + 4] = (dest >>> 24) & 1 ? 0xff : 0;
      data[pos + 3] = (dest >>> 16) & 0xff;
      data[pos + 2] = (dest >>> 8) & 0xff;
      data[pos + 1] = dest & 0xff;
      pos += 5;
    } else { prevMask = ((prevMask << 1) & 7) | 1; pos++; }
  }
  return data;
}
