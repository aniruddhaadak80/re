import { test, expect, type Page } from '@playwright/test';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const samples = join(here, '..', '..', '..', 'samples');

function watch(page: Page): string[] {
  const errors: string[] = [];
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`console: ${m.text()}`); });
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  return errors;
}

async function openTriage(page: Page, file: string) {
  await page.goto('analyze');
  await page.getByTestId('file-input').setInputFiles(join(samples, file));
  await expect(page.getByTestId('tab-triage')).toBeVisible({ timeout: 45_000 });
  await page.getByTestId('tab-triage').click();
  await expect(page.getByTestId('triage')).toBeVisible();
}

test('triage card for the capability demo PE: profile, ATT&CK, MBC and evidence that opens the hex view', async ({ page }) => {
  const errors = watch(page);
  await openTriage(page, 'triage/capdemo-x64.exe');
  await expect(page.getByTestId('triage-profile')).toBeVisible();
  expect(Number(await page.getByTestId('triage-count').innerText())).toBeGreaterThanOrEqual(15);
  const attack = page.getByTestId('triage-attack');
  await expect(attack).toContainText('Defense Evasion');
  await expect(attack).toContainText('T1622');
  await expect(page.getByTestId('triage-mbc')).toContainText('B0001');
  const cap = page.getByTestId('triage-capability').filter({ hasText: 'check for debugger with API' });
  await expect(cap).toBeVisible();
  await expect(cap).toContainText('IsDebuggerPresent');
  // filter narrows the list
  await page.getByTestId('triage-filter').fill('T1083');
  await expect(page.getByTestId('triage-capability').filter({ hasText: 'enumerate files on Windows' })).toBeVisible();
  await expect(page.getByTestId('triage-capability').filter({ hasText: 'check for debugger with API' })).toHaveCount(0);
  await page.getByTestId('triage-filter').fill('');
  // an evidence offset opens the hex view at those bytes
  await cap.getByTestId('evidence-offset').first().click();
  await expect(page.getByTestId('panel-hex')).toBeVisible();
  expect(errors).toEqual([]);
});

test('custom capa rules run in the browser and SARIF downloads', async ({ page }) => {
  const errors = watch(page);
  await openTriage(page, 'triage/capdemo-x64.exe');
  await page.getByText('Run with your own rules (capa format YAML)').click();
  await page.getByTestId('triage-rules').fill([
    'rule:',
    '  meta:',
    '    name: reference the demo stack string',
    '    namespace: custom/demo',
    '    scopes: {static: file}',
    "    att&ck: ['Discovery::System Information Discovery [T1082]']",
    '  features:',
    '    - substring: RevLensDemo',
  ].join('\n'));
  await page.getByTestId('triage-run').click();
  await expect(page.getByTestId('triage-capability').filter({ hasText: 'reference the demo stack string' })).toBeVisible({ timeout: 45_000 });
  const download = page.waitForEvent('download');
  await page.getByTestId('triage-sarif').click();
  const d = await download;
  expect(d.suggestedFilename()).toBe('capdemo-x64.exe.triage.sarif');
  expect(errors).toEqual([]);
});

test('triage tab on mobile and in the light theme', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('analyze');
  await page.evaluate(() => localStorage.setItem('revlens.settings', JSON.stringify({ theme: 'sun', accent: 'gold', motion: 'reduced' })));
  const errors = watch(page);
  await openTriage(page, 'triage/capdemo-x64.elf');
  await expect(page.getByTestId('triage-attack')).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
  expect(errors).toEqual([]);
});
