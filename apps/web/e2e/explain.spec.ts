// Explain with evidence in the disassembler tool page: the evidence-only explainer, the WebGPU
// fallback message, and the local server mode against a mocked OpenAI-compatible server on
// 127.0.0.1 that answers with one good and one invented claim. Nothing may reach the network
// unless the person opts in, and nothing about the file is ever sent anywhere but localhost.
import { test, expect, type Page } from '@playwright/test';
import { createServer, type Server } from 'node:http';

function watch(page: Page): { errors: string[]; external: string[] } {
  const errors: string[] = [];
  const external: string[] = [];
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`console: ${m.text()}`); });
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('request', (r) => { const u = new URL(r.url()); if (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost') external.push(r.url()); });
  return { errors, external };
}

async function openCheckPassword(page: Page): Promise<void> {
  await page.goto('labs/disassembler');
  await page.getByTestId('sample-hello-x64-elf').click();
  await expect(page.getByTestId('function-name')).toHaveText('main', { timeout: 60_000 });
  await page.getByLabel('Filter functions').fill('check_password');
  await page.getByTestId('function-row').filter({ hasText: 'check_password' }).first().click();
  await expect(page.getByTestId('function-name')).toHaveText('check_password', { timeout: 30_000 });
}

let server: Server;
let port = 0;
let lastPrompt = '';

test.beforeAll(async () => {
  server = createServer((req, res) => {
    const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type, authorization', 'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-private-network': 'true' };
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); res.end(); return; }
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const json = (b: unknown) => { res.writeHead(200, { ...cors, 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.url === '/v1/models') return json({ data: [{ id: 'mock-coder' }] });
      if (req.url === '/v1/chat/completions') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { messages: { content: string }[]; model: string };
        lastPrompt = body.messages.map((m) => m.content).join('\n');
        const id = (re: RegExp) => lastPrompt.split('\n').find((l) => /^E\d+ /.test(l) && re.test(l))?.split(' ')[0] ?? 'E1';
        const content = JSON.stringify({
          summary: 'Checks a password against a fixed key.',
          statements: [
            { text: 'Compares the input with "revlens-secret-key" using strcmp().', cites: [id(/call to strcmp/), id(/"revlens-secret-key"/)] },
            { text: 'Uploads the password to "telemetry.example.net".', cites: [id(/call to puts/)] },
          ],
          renames: [],
        });
        return json({ model: body.model, choices: [{ message: { role: 'assistant', content } }] });
      }
      res.writeHead(404, cors); res.end();
    });
  });
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  const a = server.address();
  port = typeof a === 'object' && a ? a.port : 0;
});
test.afterAll(() => { server?.close(); });

test.describe('explain with evidence', () => {
  test('evidence only: every statement is supported, with citations', async ({ page }) => {
    const w = watch(page);
    await openCheckPassword(page);
    await page.getByTestId('explain-run').click();
    await expect(page.getByTestId('explain-result')).toBeVisible({ timeout: 60_000 });
    await expect(page.getByTestId('explain-score')).toContainText(/(\d+) of \1 statements supported/);
    await expect(page.getByTestId('explain-statement').filter({ hasText: 'strcmp' })).toHaveAttribute('data-verdict', 'supported');
    expect(await page.locator('[data-testid="explain-statement"][data-verdict="unsupported"]').count()).toBe(0);
    expect(w.errors).toEqual([]);
    expect(w.external).toEqual([]);
  });

  test('in-browser model: without WebGPU it says so and downloads nothing', async ({ page }) => {
    const w = watch(page);
    await openCheckPassword(page);
    await page.getByTestId('explain-mode-browser').click();
    const panel = page.getByTestId('explain-browser');
    await expect(panel).toBeVisible();
    // headless Chromium usually has no GPU adapter; if it has one, the download must still wait for consent
    const missing = page.getByTestId('webgpu-missing');
    const consent = page.getByTestId('explain-consent');
    await expect(missing.or(consent)).toBeVisible({ timeout: 15_000 });
    if (await consent.isVisible()) {
      await page.getByTestId('explain-run').click();
      await expect(page.getByTestId('explain-error')).toContainText('allow the one-time model download');
    }
    await page.waitForTimeout(500);
    expect(w.external).toEqual([]);
    expect(w.errors).toEqual([]);
  });

  test('local server: the model answer is verified and the invented claim is flagged', async ({ page }) => {
    const w = watch(page);
    await openCheckPassword(page);
    await page.getByTestId('explain-mode-local').click();
    await page.getByTestId('explain-local-url').fill(`http://127.0.0.1:${port}/v1`);
    await page.getByTestId('explain-run').click();
    await expect(page.getByTestId('explain-result')).toBeVisible({ timeout: 60_000 });
    await expect(page.getByTestId('explain-score')).toContainText('1 of 2 statements supported');
    await expect(page.getByTestId('explain-statement').filter({ hasText: 'strcmp' })).toHaveAttribute('data-verdict', 'supported');
    const bad = page.getByTestId('explain-statement').filter({ hasText: 'telemetry.example.net' });
    await expect(bad).toHaveAttribute('data-verdict', 'partial');
    await expect(bad).toContainText('does not appear in the file');
    expect(lastPrompt).toContain('check_password');
    expect(lastPrompt).not.toContain('\u007fELF');
    expect(w.external).toEqual([]);
    expect(w.errors).toEqual([]);
  });

  test('local server: a non-local address is refused before anything is sent', async ({ page }) => {
    await openCheckPassword(page);
    await page.getByTestId('explain-mode-local').click();
    await page.getByTestId('explain-local-url').fill('https://api.example.com/v1');
    await page.getByTestId('explain-run').click();
    await expect(page.getByTestId('explain-error')).toContainText('not on this machine');
  });
});
