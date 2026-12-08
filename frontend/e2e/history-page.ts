import { expect, type Page, type Request } from '@playwright/test';
import { isPage, type ScanPage } from '../src/api';

// A secondary cleanup failure must not replace the original failed assertion.
// Cleanup failure alone still fails; neither path can turn a failure into success.
export async function runWithHistoryCleanup(body: () => Promise<void>, cleanup: () => Promise<void>): Promise<void> {
  let bodyFailed = false;
  let primaryError: unknown;
  try { await body(); }
  catch (error) { bodyFailed = true; primaryError = error; }
  let cleanupFailed = false;
  let cleanupError: unknown;
  try { await cleanup(); }
  catch (error) { cleanupFailed = true; cleanupError = error; }
  if (bodyFailed) {
    if (cleanupFailed) {
      try { console.warn('Owned history cleanup also failed; the original test failure is preserved.'); }
      catch { /* Diagnostic failure must not replace the already-failed body either. */ }
    }
    throw primaryError;
  }
  if (cleanupFailed) throw cleanupError;
}

// Both fixtures seed retained scans. A missing loading message alone can also mean
// that the signed-in shell has not mounted yet.
export async function openRetainedScan(page: Page, scan: string, origin: string) {
  // The three human actors own separate pages. Activate this actor's page
  // before taking the native selection action for that actor.
  await page.bringToFront();
  const history = page.getByRole('region', { name: 'Scan history', exact: true });
  await expect(history.locator('.scans li').first()).toBeVisible();
  // Selecting the already-selected UUID is intentionally a no-op in ScanShell
  // and therefore emits no detail/posture reads. Return to the empty selection
  // first so this helper always owns the two exact reads it proves below.
  const back = page.getByRole('button', { name: 'Back to scan selection', exact: true });
  // The rendered selection is authoritative. A stale or not-yet-synchronized URL
  // must not let a same-selection click collapse into the existing UUID and emit
  // no reads. Always leave a rendered selection before reopening the target.
  const guidance = page.getByText(
    'Select a scan to view its exact scope and report availability.',
    { exact: true }
  );
  // isVisible() is an instantaneous probe. First wait for the selected section
  // to commit one of its two mutually exclusive states so a temporarily absent
  // Back control cannot be mistaken for a settled empty selection.
  await expect(back.or(guidance)).toBeVisible();
  if (await back.isVisible()) {
    await back.click();
    // pushState is synchronous, but the React selection commit is not. Prove
    // the empty-selection render before reselecting so the two state updates
    // cannot collapse into the same UUID and suppress its read effect.
    await expect(guidance).toBeVisible();
    await expect(back).toHaveCount(0);
    await expect.poll(() => new URL(page.url()).searchParams.get('scan')).toBeNull();
  }
  const input = history.getByLabel('Open scan by UUID');
  await input.fill(scan);
  await expect(input).toHaveValue(scan);

  const detailUrl = origin + '/dashboard/api/scans/' + scan;
  const postureUrl = detailUrl + '/technical-posture';
  const started = new Set<Request>();
  let detailStarted = false, postureStarted = false, detailReceived = false, postureReceived = false;
  function record(request: Request) {
    if (request.method() !== 'GET') return;
    const url = request.url();
    if (url !== detailUrl && url !== postureUrl) return;
    started.add(request);
    if (url === detailUrl) detailStarted = true;
    else postureStarted = true;
  }
  function getResponse(url: string) {
    return page.waitForResponse(response => {
      if (response.url() !== url || !started.has(response.request())) return false;
      if (url === detailUrl) detailReceived = true;
      else postureReceived = true;
      return true;
    });
  }
  page.on('request', record);
  let clicked = false;
  try {
    const [detail, posture] = await Promise.all([
      getResponse(detailUrl), getResponse(postureUrl),
      history.getByRole('button', { name: 'Open scan', exact: true }).click().then(() => { clicked = true; })
    ]);
    expect(detail.status()).toBe(200);
    expect(posture.status()).toBe(200);
    expect(new URL(page.url()).searchParams.get('scan')).toBe(scan);
    return posture;
  } catch (error) {
    // Log only fixed boundary flags, even when the browser is already closing.
    console.warn('Retained scan selection', { clicked, detailStarted, postureStarted, detailReceived, postureReceived });
    throw error;
  } finally { page.off('request', record); }
}

// A pagination response is not a settled UI. Keep subsequent native interactions
// after the exact current page is rendered, not across its asynchronous relayout.
export async function turnHistoryPage(page: Page, direction: 'Next page' | 'Previous page', offset: number): Promise<ScanPage> {
  const origin = new URL(page.url()).origin;
  const started = new Set<Request>();
  function record(request: Request) {
    const url = new URL(request.url());
    if (request.method() === 'GET' && url.origin === origin
      && url.pathname === '/dashboard/api/scans'
      && url.search === `?limit=25&offset=${offset}`) started.add(request);
  }
  page.on('request', record);
  const received = page.waitForResponse(response => started.has(response.request()));
  try {
    const [, response] = await Promise.all([
      page.getByRole('button', { name: direction, exact: true }).click(), received
    ]);
    expect(response.status()).toBe(200);
    const value: unknown = await response.json();
    if (!isPage(value)) throw new Error('The current scan-history response is unsupported.');
    expect(value.limit).toBe(25);
    expect(value.offset).toBe(offset);
    expect(value.items.length).toBeLessThanOrEqual(25);
    const history = page.getByRole('region', { name: 'Scan history', exact: true });
    await expect(history.locator('.scans li')).toHaveCount(value.items.length);
    await expect(history.locator('.scans .mono')).toHaveText(value.items.map(scan => scan.scan_id));
    await expect(history.getByText('Loading scan history…', { exact: true })).toHaveCount(0);
    return value;
  } finally { page.off('request', record); }
}
