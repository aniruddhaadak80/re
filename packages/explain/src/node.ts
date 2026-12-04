// Node entry: path inputs, names and ledger files, and REVLENS_LLM_* defaults.
import { open, readFile, writeFile, rename, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { setNodeHooks } from './tools.js';

const MAX_FILE = 512 * 1024 * 1024;

setNodeHooks({
  async readFile(p) {
    // one descriptor for the check and the read, so the file cannot be swapped in between
    const fh = await open(p, 'r');
    try {
      const st = await fh.stat();
      if (!st.isFile()) throw new Error(`${p} is not a regular file`);
      if (st.size > MAX_FILE) throw new Error(`${p} is larger than 512 MiB`);
      const b = await fh.readFile();
      return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
    } finally { await fh.close(); }
  },
  async readText(p) { try { return await readFile(p, 'utf8'); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return undefined; throw e; } },
  async writeText(p, text) { await mkdir(dirname(p), { recursive: true }); const tmp = `${p}.tmp-${process.pid}`; await writeFile(tmp, text); await rename(tmp, p); },
  env() {
    const e = process.env;
    return {
      provider: e.REVLENS_LLM_PROVIDER || undefined,
      baseUrl: e.REVLENS_LLM_BASE_URL || undefined,
      model: e.REVLENS_LLM_MODEL || undefined,
      apiKey: e.REVLENS_LLM_API_KEY || undefined,
      allowRemote: e.REVLENS_LLM_ALLOW_REMOTE === '1' || e.REVLENS_LLM_ALLOW_REMOTE === 'true',
    };
  },
});

export * from './index.js';
