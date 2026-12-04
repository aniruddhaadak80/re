// EFI 1.1 and Tiano decompression, written from the UEFI specification's description of the
// compression format (an LZ77 window coded with static Huffman blocks, like LHA's -lh5-).
// The two variants differ only in the width of the position-set count: 4 bits for EFI
// (13 bit window), 5 bits for Tiano (19 bit window). Input is an 8 byte header (compressed
// size, original size, little endian) followed by an MSB-first bit stream of blocks: a 16 bit
// symbol count, the code length table for the "extra" set, the literal/length code lengths,
// and the position code lengths, then that many symbols.
//
// Hostile input: every table is bounds checked, a bad Huffman table or a back reference before
// the start of the output throws, output is capped, and reading past the stream yields zeros
// (as the reference decoder does) but a block that has to read past it is reported.

import { ParseError } from '../util.js';

const BITBUFSIZ = 32;
const MAXMATCH = 256;
const THRESHOLD = 3;
const CODE_BIT = 16;
const MAXPBIT = 5;
const TBIT = 5;
const MAXNP = (1 << MAXPBIT) - 1;
const NT = CODE_BIT + 3;
const NPT = Math.max(NT, MAXNP);
const NC = 0xff + MAXMATCH + 2 - THRESHOLD;
const CBIT = 9;

export type EfiCompressVariant = 'efi' | 'tiano';

export interface EfiDecompressOptions {
  offset?: number;
  end?: number;
  /** refuse to produce more than this many bytes (default 64 MiB) */
  maxOut?: number;
}

/** Reads the 8 byte header: compressed and original sizes. */
export function efiCompressHeader(b: Uint8Array, offset = 0): { compressedSize: number; originalSize: number } {
  if (offset < 0 || offset + 8 > b.length) throw new ParseError('EFI compressed data shorter than its 8 byte header', offset);
  const u32 = (o: number): number => (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
  return { compressedSize: u32(offset), originalSize: u32(offset + 4) };
}

class Decoder {
  bitBuf = 0;
  subBitBuf = 0;
  bitCount = 0;
  inPos: number;
  compLeft: number;
  overrun = 0;
  blockSize = 0;
  readonly left = new Uint16Array(2 * NC - 1);
  readonly right = new Uint16Array(2 * NC - 1);
  readonly cLen = new Uint8Array(NC);
  readonly ptLen = new Uint8Array(NPT);
  readonly cTable = new Uint16Array(4096);
  readonly ptTable = new Uint16Array(256);

  constructor(readonly src: Uint8Array, start: number, compSize: number, readonly pBit: number) {
    this.inPos = start;
    this.compLeft = compSize;
    this.fill(BITBUFSIZ);
  }

  fill(n: number): void {
    this.bitBuf = n >= 32 ? 0 : (this.bitBuf << n) >>> 0;
    while (n > this.bitCount) {
      n -= this.bitCount;
      if (n < 32) this.bitBuf = (this.bitBuf | (this.subBitBuf << n)) >>> 0;
      if (this.compLeft > 0) { this.compLeft--; this.subBitBuf = this.src[this.inPos++]!; }
      else { this.subBitBuf = 0; this.overrun++; }
      this.bitCount = 8;
    }
    this.bitCount -= n;
    this.bitBuf = (this.bitBuf | (this.subBitBuf >>> this.bitCount)) >>> 0;
  }

  bits(n: number): number {
    if (n <= 0) return 0;
    const out = this.bitBuf >>> (BITBUFSIZ - n);
    this.fill(n);
    return out;
  }

  /** Canonical Huffman table: direct lookup for short codes, a binary tree in left/right for longer ones. */
  makeTable(numChar: number, bitLen: Uint8Array, tableBits: number, table: Uint16Array): void {
    const count = new Uint32Array(17), weight = new Uint32Array(17), start = new Uint32Array(18);
    for (let i = 0; i < numChar; i++) {
      const l = bitLen[i]!;
      if (l > 16) throw new ParseError('EFI decompression: code length over 16 bits');
      count[l]!++;
    }
    for (let i = 1; i <= 16; i++) start[i + 1] = start[i]! + (count[i]! << (16 - i));
    if (start[17] !== 1 << 16) throw new ParseError('EFI decompression: bad Huffman table');
    const ju = 16 - tableBits;
    for (let i = 1; i <= tableBits; i++) { start[i] = start[i]! >>> ju; weight[i] = 1 << (tableBits - i); }
    for (let i = tableBits + 1; i <= 16; i++) weight[i] = 1 << (16 - i);
    let idx = start[tableBits + 1]! >>> ju;
    const tableSize = 1 << tableBits;
    if (idx !== 0) while (idx < tableSize) table[idx++] = 0;
    let avail = numChar;
    const mask = 1 << (15 - tableBits);
    for (let ch = 0; ch < numChar; ch++) {
      const len = bitLen[ch]!;
      if (len === 0) continue;
      const next = start[len]! + weight[len]!;
      if (len <= tableBits) {
        if (next > tableSize) throw new ParseError('EFI decompression: Huffman table overflow');
        for (let i = start[len]!; i < next; i++) table[i] = ch;
      } else {
        let code = start[len]!;
        // pointer: which array and which slot
        let arr: Uint16Array = table, slot = code >>> ju;
        if (slot >= tableSize) throw new ParseError('EFI decompression: Huffman table overflow');
        for (let k = len - tableBits; k > 0; k--) {
          if (arr[slot] === 0) {
            if (avail >= 2 * NC - 1) throw new ParseError('EFI decompression: Huffman tree overflow');
            this.right[avail] = 0; this.left[avail] = 0; arr[slot] = avail++;
          }
          const nodeIdx = arr[slot]!;
          if (nodeIdx >= 2 * NC - 1) throw new ParseError('EFI decompression: bad Huffman tree');
          arr = code & mask ? this.right : this.left;
          slot = nodeIdx;
          code = (code << 1) & 0xffff;
        }
        arr[slot] = ch;
      }
      start[len] = next;
    }
  }

  walk(v: number, limit: number, lookBits: number): number {
    let mask = 1 << (BITBUFSIZ - 1 - lookBits) >>> 0;
    let guard = 0;
    while (v >= limit) {
      if (v >= 2 * NC - 1 || ++guard > 32) throw new ParseError('EFI decompression: bad Huffman tree');
      v = (this.bitBuf & mask) ? this.right[v]! : this.left[v]!;
      mask >>>= 1;
    }
    return v;
  }

  readPtLen(nn: number, nBit: number, special: number): void {
    const number = this.bits(nBit);
    if (number === 0) {
      const c = this.bits(nBit);
      this.ptTable.fill(c);
      this.ptLen.fill(0, 0, nn);
      return;
    }
    if (number > nn) throw new ParseError('EFI decompression: too many code lengths');
    let i = 0;
    while (i < number && i < NPT) {
      let c = this.bitBuf >>> (BITBUFSIZ - 3);
      if (c === 7) {
        let mask = 1 << (BITBUFSIZ - 1 - 3);
        while (mask & this.bitBuf) { mask >>>= 1; c++; if (c > 16) throw new ParseError('EFI decompression: code length over 16 bits'); }
      }
      this.fill(c < 7 ? 3 : c - 3);
      this.ptLen[i++] = c;
      if (i === special) {
        let z = this.bits(2);
        while (z-- > 0 && i < NPT) this.ptLen[i++] = 0;
      }
    }
    while (i < nn && i < NPT) this.ptLen[i++] = 0;
    this.makeTable(nn, this.ptLen, 8, this.ptTable);
  }

  readCLen(): void {
    const number = this.bits(CBIT);
    if (number === 0) {
      const c = this.bits(CBIT);
      this.cLen.fill(0);
      this.cTable.fill(c);
      return;
    }
    let i = 0;
    while (i < number && i < NC) {
      const c = this.walk(this.ptTable[this.bitBuf >>> (BITBUFSIZ - 8)]!, NT, 8);
      this.fill(this.ptLen[c]!);
      if (c <= 2) {
        let z = c === 0 ? 1 : c === 1 ? this.bits(4) + 3 : this.bits(CBIT) + 20;
        while (z-- > 0 && i < NC) this.cLen[i++] = 0;
      } else this.cLen[i++] = c - 2;
    }
    while (i < NC) this.cLen[i++] = 0;
    this.makeTable(NC, this.cLen, 12, this.cTable);
  }

  decodeC(): number {
    if (this.blockSize === 0) {
      this.blockSize = this.bits(16);
      this.readPtLen(NT, TBIT, 3);
      this.readCLen();
      this.readPtLen(MAXNP, this.pBit, -1);
    }
    this.blockSize--;
    const c = this.walk(this.cTable[this.bitBuf >>> (BITBUFSIZ - 12)]!, NC, 12);
    this.fill(this.cLen[c]!);
    return c;
  }

  decodeP(): number {
    const v = this.walk(this.ptTable[this.bitBuf >>> (BITBUFSIZ - 8)]!, MAXNP, 8);
    this.fill(this.ptLen[v]!);
    return v > 1 ? (1 << (v - 1)) + this.bits(v - 1) : v;
  }
}

/** Decompresses EFI 1.1 ('efi') or Tiano ('tiano') compressed data. */
export function efiDecompress(b: Uint8Array, variant: EfiCompressVariant, opts: EfiDecompressOptions = {}): Uint8Array {
  const off = opts.offset ?? 0;
  const end = Math.min(opts.end ?? b.length, b.length);
  const { compressedSize, originalSize } = efiCompressHeader(b, off);
  const max = opts.maxOut ?? 64 << 20;
  if (originalSize > max) throw new ParseError(`EFI decompression: ${originalSize} bytes would pass the output cap of ${max}`, off + 4);
  if (off + 8 + compressedSize > end) throw new ParseError('EFI compressed data is truncated', off);
  const out = new Uint8Array(originalSize);
  if (originalSize === 0) return out;
  const d = new Decoder(b, off + 8, compressedSize, variant === 'efi' ? 4 : 5);
  let o = 0;
  while (o < originalSize) {
    const c = d.decodeC();
    if (d.overrun > 4) throw new ParseError('EFI decompression ran past the end of the compressed data');
    if (c < 256) { out[o++] = c; continue; }
    let len = c - (256 - THRESHOLD);
    let from = o - d.decodeP() - 1;
    if (from < 0) throw new ParseError('EFI decompression: back reference before the start of the output');
    while (len-- > 0 && o < originalSize) out[o++] = out[from++]!;
  }
  return out;
}

/**
 * Tries both variants and returns the one that decodes cleanly. Section type 1 ("standard
 * compression") is EFI by the spec but many vendor images put Tiano data there.
 */
export function efiDecompressAny(b: Uint8Array, prefer: EfiCompressVariant, opts: EfiDecompressOptions = {}): { data: Uint8Array; variant: EfiCompressVariant } {
  const order: EfiCompressVariant[] = prefer === 'efi' ? ['efi', 'tiano'] : ['tiano', 'efi'];
  let first: Error | undefined;
  for (const variant of order) {
    try { return { data: efiDecompress(b, variant, opts), variant }; } catch (e) { first ??= e as Error; }
  }
  throw first!;
}
