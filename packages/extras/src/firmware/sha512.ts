// Synchronous SHA-384 and SHA-512 (FIPS 180-4) on 32 bit halves, for Image4 and Qualcomm
// hash tables in browsers and Node without Web Crypto's async API.

const K_HEX = [
  '428a2f98d728ae22', '7137449123ef65cd', 'b5c0fbcfec4d3b2f', 'e9b5dba58189dbbc', '3956c25bf348b538', '59f111f1b605d019', '923f82a4af194f9b', 'ab1c5ed5da6d8118',
  'd807aa98a3030242', '12835b0145706fbe', '243185be4ee4b28c', '550c7dc3d5ffb4e2', '72be5d74f27b896f', '80deb1fe3b1696b1', '9bdc06a725c71235', 'c19bf174cf692694',
  'e49b69c19ef14ad2', 'efbe4786384f25e3', '0fc19dc68b8cd5b5', '240ca1cc77ac9c65', '2de92c6f592b0275', '4a7484aa6ea6e483', '5cb0a9dcbd41fbd4', '76f988da831153b5',
  '983e5152ee66dfab', 'a831c66d2db43210', 'b00327c898fb213f', 'bf597fc7beef0ee4', 'c6e00bf33da88fc2', 'd5a79147930aa725', '06ca6351e003826f', '142929670a0e6e70',
  '27b70a8546d22ffc', '2e1b21385c26c926', '4d2c6dfc5ac42aed', '53380d139d95b3df', '650a73548baf63de', '766a0abb3c77b2a8', '81c2c92e47edaee6', '92722c851482353b',
  'a2bfe8a14cf10364', 'a81a664bbc423001', 'c24b8b70d0f89791', 'c76c51a30654be30', 'd192e819d6ef5218', 'd69906245565a910', 'f40e35855771202a', '106aa07032bbd1b8',
  '19a4c116b8d2d0c8', '1e376c085141ab53', '2748774cdf8eeb99', '34b0bcb5e19b48a8', '391c0cb3c5c95a63', '4ed8aa4ae3418acb', '5b9cca4f7763e373', '682e6ff3d6b2b8a3',
  '748f82ee5defb2fc', '78a5636f43172f60', '84c87814a1f0ab72', '8cc702081a6439ec', '90befffa23631e28', 'a4506cebde82bde9', 'bef9a3f7b2c67915', 'c67178f2e372532b',
  'ca273eceea26619c', 'd186b8c721c0c207', 'eada7dd6cde0eb1e', 'f57d4f7fee6ed178', '06f067aa72176fba', '0a637dc5a2c898a6', '113f9804bef90dae', '1b710b35131c471b',
  '28db77f523047d84', '32caab7b40c72493', '3c9ebe0a15c9bebc', '431d67c49c100d4c', '4cc5d4becb3e42b6', '597f299cfc657e2a', '5fcb6fab3ad6faec', '6c44198c4a475817',
];
const K = new Uint32Array(160);
K_HEX.forEach((h, i) => { K[i * 2] = parseInt(h.slice(0, 8), 16); K[i * 2 + 1] = parseInt(h.slice(8), 16); });

const IV512 = ['6a09e667f3bcc908', 'bb67ae8584caa73b', '3c6ef372fe94f82b', 'a54ff53a5f1d36f1', '510e527fade682d1', '9b05688c2b3e6c1f', '1f83d9abfb41bd6b', '5be0cd19137e2179'];
const IV384 = ['cbbb9d5dc1059ed8', '629a292a367cd507', '9159015a3070dd17', '152fecd8f70e5939', '67332667ffc00b31', '8eb44a8768581511', 'db0c2e0d64f98fa7', '47b5481dbefa4fa4'];

function digest(input: Uint8Array, iv: string[], outWords: number): string {
  const H = new Uint32Array(16);
  iv.forEach((h, i) => { H[i * 2] = parseInt(h.slice(0, 8), 16); H[i * 2 + 1] = parseInt(h.slice(8), 16); });
  const len = input.length;
  const total = Math.ceil((len + 17) / 128) * 128;
  const tail = new Uint8Array(total - Math.floor(len / 128) * 128);
  const fullBlocks = Math.floor(len / 128);
  tail.set(input.subarray(fullBlocks * 128));
  tail[len - fullBlocks * 128] = 0x80;
  const bits = len * 8;
  const tdv = new DataView(tail.buffer);
  tdv.setUint32(tail.length - 8, Math.floor(bits / 0x100000000));
  tdv.setUint32(tail.length - 4, bits >>> 0);
  const W = new Uint32Array(160);
  const block = (b: Uint8Array, o: number): void => {
    for (let i = 0; i < 32; i++) W[i] = ((b[o + i * 4] as number) << 24 | (b[o + i * 4 + 1] as number) << 16 | (b[o + i * 4 + 2] as number) << 8 | (b[o + i * 4 + 3] as number)) >>> 0;
    for (let i = 16; i < 80; i++) {
      const xh = W[(i - 15) * 2] as number, xl = W[(i - 15) * 2 + 1] as number;
      const s0h = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7);
      const s0l = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));
      const yh = W[(i - 2) * 2] as number, yl = W[(i - 2) * 2 + 1] as number;
      const s1h = ((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6);
      const s1l = ((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26));
      let lo = (s0l >>> 0) + (s1l >>> 0) + (W[(i - 7) * 2 + 1] as number) + (W[(i - 16) * 2 + 1] as number);
      const hi = (s0h >>> 0) + (s1h >>> 0) + (W[(i - 7) * 2] as number) + (W[(i - 16) * 2] as number) + Math.floor(lo / 0x100000000);
      lo >>>= 0;
      W[i * 2] = hi >>> 0; W[i * 2 + 1] = lo;
    }
    let ah = H[0] as number, al = H[1] as number, bh = H[2] as number, bl = H[3] as number, ch = H[4] as number, cl = H[5] as number, dh = H[6] as number, dl = H[7] as number;
    let eh = H[8] as number, el = H[9] as number, fh = H[10] as number, fl = H[11] as number, gh = H[12] as number, gl = H[13] as number, hh = H[14] as number, hl = H[15] as number;
    for (let i = 0; i < 80; i++) {
      const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
      const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
      const chh = (eh & fh) ^ (~eh & gh), chl = (el & fl) ^ (~el & gl);
      let t1l = (hl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (K[i * 2 + 1] as number) + (W[i * 2 + 1] as number);
      const t1h = (hh >>> 0) + (S1h >>> 0) + (chh >>> 0) + (K[i * 2] as number) + (W[i * 2] as number) + Math.floor(t1l / 0x100000000);
      t1l >>>= 0;
      const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
      const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
      const mjh = (ah & bh) ^ (ah & ch) ^ (bh & ch), mjl = (al & bl) ^ (al & cl) ^ (bl & cl);
      const t2l = (S0l >>> 0) + (mjl >>> 0);
      const t2h = (S0h >>> 0) + (mjh >>> 0) + Math.floor(t2l / 0x100000000);
      hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
      const nel = (dl >>> 0) + t1l;
      eh = ((dh >>> 0) + t1h + Math.floor(nel / 0x100000000)) >>> 0; el = nel >>> 0;
      dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
      const nal = t1l + (t2l >>> 0);
      ah = (t1h + t2h + Math.floor(nal / 0x100000000)) >>> 0; al = nal >>> 0;
    }
    const add = (i: number, h: number, l: number): void => {
      const lo = (H[i * 2 + 1] as number) + (l >>> 0);
      H[i * 2] = ((H[i * 2] as number) + (h >>> 0) + Math.floor(lo / 0x100000000)) >>> 0;
      H[i * 2 + 1] = lo >>> 0;
    };
    add(0, ah, al); add(1, bh, bl); add(2, ch, cl); add(3, dh, dl); add(4, eh, el); add(5, fh, fl); add(6, gh, gl); add(7, hh, hl);
  };
  for (let i = 0; i < fullBlocks; i++) block(input, i * 128);
  for (let o = 0; o < tail.length; o += 128) block(tail, o);
  let s = '';
  for (let i = 0; i < outWords * 2; i++) s += (H[i] as number).toString(16).padStart(8, '0');
  return s;
}

export function sha512(b: Uint8Array): string { return digest(b, IV512, 8); }
export function sha384(b: Uint8Array): string { return digest(b, IV384, 6); }
