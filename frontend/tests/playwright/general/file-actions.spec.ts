import { checkForNotification, expect, test } from "../test-setup";

const copyDestLabel = (page: import("@playwright/test").Page) =>
  page.locator('div[aria-label="copy-prompt"] .move-copy-path-picker');

/** Matches `_docker/src/general/backend/server-config.yaml` source name. */
const GENERAL_COPY_SOURCE = "playwright + files";

test("info from listing", async({ page, checkForErrors }) => {
  await page.goto("/files/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - playwright-files");
  await page.locator('a[aria-label="file.tar.gz"]').waitFor({ state: 'visible' });
  await page.locator('a[aria-label="file.tar.gz"]').click( { button: "right" });
  await page.locator('.selected-count-header').waitFor({ state: 'visible' });
  await expect(page.locator('.selected-count-header')).toHaveText('1');
  await page.locator('button[aria-label="Info"]').click();
  await expect(page.locator('span[aria-label="info display name"]')).toHaveText('file.tar.gz');
  checkForErrors();
});

test("info from search", async({ page, checkForErrors }) => {
  await page.goto("/files/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - playwright-files");
  await page.locator('#search-bar-input').click()
  await page.locator('#search-input').fill('file.tar.gz');
  await expect(page.locator('#result-list')).toHaveCount(1);
  await page.locator('li[aria-label="file.tar.gz"]').click({ button: "right" });
  await page.locator('button[aria-label="Info"]').click();
  await expect(page.locator('span[aria-label="info display name"]')).toHaveText('file.tar.gz');
  checkForErrors();
})

test("short Chinese search keeps the authorized source and folder", async ({ page, checkForErrors }) => {
  const file = "皇宗大米主图.txt";
  const params = new URLSearchParams({ source: GENERAL_COPY_SOURCE, path: `/myfolder/${file}` });
  expect((await page.request.post(`/api/resources?${params}`, { data: 'fixture' })).status()).toBe(200);
  await page.goto("/files/playwright%20%2B%20files/myfolder/");
  await expect(page.getByText(file, { exact: true })).toBeVisible();
  await page.locator('#search-bar-input').click();
  await expect(page.locator('#results .searchContext:not(select)')).toContainText('/myfolder/');
  for (const term of ["米", "主图", "皇宗"]) {
    const searched = page.waitForResponse(response => {
      const u = new URL(response.url());
      return u.pathname.endsWith('/tools/search') && u.searchParams.get('query') === term;
    });
    await page.locator('#search-input').fill(term);
    expect((await searched).status()).toBe(200);
    await expect(page.locator(`li[aria-label="${file}"]`)).toBeVisible();
  }
  checkForErrors();
});

test("open from search", async({ page, checkForErrors }) => {
  await page.goto("/files/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - playwright-files");
  await page.locator('#search-bar-input').click()
  await page.locator('#search-input').fill('file.tar.gz');
  await expect(page.locator('#result-list')).toHaveCount(1);
  await page.locator('li[aria-label="file.tar.gz"]').click();
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - file.tar.gz");
  await expect(page.locator('#previewer')).toContainText('Preview is not available for this file.');
  checkForErrors();
})

test("open nested file in /files dir from search", async({ page, checkForErrors }) => {
  await page.goto("/files/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - playwright-files");
  await page.locator('#search-bar-input').click()
  await page.locator('#search-input').fill('binary');
  await expect(page.locator('#result-list')).toHaveCount(1);
  await page.locator('li[aria-label="binary.dat"]').click();
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - binary.dat");
  await expect(page.locator('#previewer')).toContainText('Preview is not available for this file.');
  checkForErrors();
})

test("open markdown file from search", async({ page, checkForErrors }) => {
  await page.goto("/files/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - playwright-files");
  await page.locator('#search-bar-input').click()
  await page.locator('#search-input').fill('for testing');
  await expect(page.locator('#result-list')).toHaveCount(1);
  await page.locator('li[aria-label="for testing.md"]').click();
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - for testing.md");
  await expect(page.locator('#markedown-viewer')).toContainText('this is a test');
  checkForErrors();
})

test("2x copy from listing to new folder", async({ page, checkForErrors }) => {
  // A hard navigation can cancel the listing refresh after the success toast.
  // Require the PATCH and the subsequent GET to finish before leaving.
  const refreshed = async () => {
    let committed = false;
    const refresh = await page.waitForResponse(r => {
      if (new URL(r.url()).pathname !== '/api/resources') return false;
      if (r.request().method() === 'PATCH' && r.status() === 200) committed = true;
      return committed && r.request().method() === 'GET';
    });
    expect(refresh.status()).toBe(200);
    expect(await refresh.finished()).toBeNull();
  };
  await page.goto("/files/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - playwright-files");
  await page.locator('a[aria-label="copyme.txt"]').waitFor({ state: 'visible' });
  await page.locator('a[aria-label="copyme.txt"]').click( { button: "right" });
  await page.locator('.selected-count-header').waitFor({ state: 'visible' });
  await expect(page.locator('.selected-count-header')).toHaveText('1');
  await page.locator('button[aria-label="Copy file"]').click();
  await expect(copyDestLabel(page)).toHaveText(`/ (${GENERAL_COPY_SOURCE})`);
  await expect(page.locator('div[aria-label="copy-prompt"] .listing-item[aria-selected="true"]')).toHaveCount(0);
  await page.locator('div[aria-label="copy-prompt"] .listing-item[aria-label="myfolder"]').click();
  await expect(page.locator('div[aria-label="copy-prompt"] .listing-item[aria-selected="true"]')).toHaveCount(1);
  await Promise.all([refreshed(), page.locator('button[aria-label="Copy"]').click()]);
  await checkForNotification(page, "Files copied successfully!");
  await page.goto("/files/playwright%20%2B%20files/myfolder/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - myfolder");
  // verify exists and copy again
  await page.locator('a[aria-label="copyme.txt"]').waitFor({ state: 'visible' });

  // create new directory
  // Ensure .listing-items is visible
  await page.locator('.listing-items').click({ button: "right" });
  await page.locator('button[aria-label="New folder"]').waitFor({ state: 'visible' });
  await page.locator('button[aria-label="New folder"]').click();
  await page.locator('input[aria-label="New Folder Name"]').waitFor({ state: 'visible' });
  await page.locator('input[aria-label="New Folder Name"]').fill('newfolder');
  await page.locator('button[aria-label="Create"]').click();
  // Wait for notification and click "Go to item" button
  await page.locator('.notification-buttons .button').waitFor({ state: 'visible' });
  await page.locator('.notification-buttons .button').click();
  await expect(page).toHaveTitle(/.* - newfolder/);
  await page.goBack();
  await expect(page).toHaveTitle(/.* - myfolder/);

  await page.locator('a[aria-label="copyme.txt"]').click( { button: "right" });
  await page.locator('.selected-count-header').waitFor({ state: 'visible' });
  await expect(page.locator('.selected-count-header')).toHaveText('1');
  await page.locator('button[aria-label="Copy file"]').click();
  await expect(copyDestLabel(page)).toHaveText(`/myfolder/ (${GENERAL_COPY_SOURCE})`);
  await page.locator('div[aria-label="copy-prompt"] .listing-item[aria-label="newfolder"]').click();
  await Promise.all([refreshed(), page.locator('button[aria-label="Copy"]').click()]);
  await checkForNotification(page, "Files copied successfully!");
  await page.goto("/files/playwright%20%2B%20files/myfolder/newfolder/");
  await expect(page).toHaveTitle(/.* - newfolder/);
  checkForErrors();
})

test("copy 'text-files' to 'folder#hash' verify folder size is updated", async({ page, checkForErrors }) => {
  await page.goto("/files/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - playwright-files");
  
  // Find folder#hash and get its size before copy
  await page.locator('a[aria-label="folder#hash"]').waitFor({ state: 'visible' });
  const folderHashLink = page.locator('a[aria-label="folder#hash"]');
  const textFilesLink = page.locator('a[aria-label="text-files"]');
  const textFilesSizeBefore = await textFilesLink.locator('.size').textContent();
  const folderHashSizeBefore = await folderHashLink.locator('.size').textContent();
  
  // Copy myfotext-filesder
  await textFilesLink.click({ button: "right" });
  await page.locator('.selected-count-header').waitFor({ state: 'visible' });
  await expect(page.locator('.selected-count-header')).toHaveText('1');
  await page.locator('button[aria-label="Copy file"]').click();
  await expect(copyDestLabel(page)).toHaveText(`/ (${GENERAL_COPY_SOURCE})`);
  await page.locator('div[aria-label="copy-prompt"] .listing-item[aria-label="folder#hash"]').click();
  await page.locator('button[aria-label="Copy"]').click();
  await checkForNotification(page, "Files copied successfully!");
  await page.locator('.notification-buttons .button').waitFor({ state: 'visible' });
  await page.locator('.notification-buttons .button').click();

  // verify folder size is updated
  const folderSizeAfter = await textFilesLink.locator('.size').textContent();
  expect(folderSizeAfter).not.toBe("0.0 bytes");
  expect(folderSizeAfter).toBe(textFilesSizeBefore);

  // Go back to root and verify the copied folder has a non-zero size
  await page.goto("/files/");
  await page.locator('a[aria-label="folder#hash"]').waitFor({ state: 'visible' });
  const copiedFolderSize = await page.locator('a[aria-label="folder#hash"]').locator('.size').textContent();
  expect(copiedFolderSize).not.toBe("0.0 bytes");
  expect(copiedFolderSize).not.toBe(folderHashSizeBefore);
  checkForErrors();
})

test("delete file moves to recycle bin and restores without overwriting", async({ page, checkForErrors }) => {
  await page.goto("/files/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - playwright-files");
  await page.locator('a[aria-label="deleteme.txt"]').waitFor({ state: 'visible' });
  await page.locator('a[aria-label="deleteme.txt"]').click({ button: "right" });
  await page.locator('.selected-count-header').waitFor({ state: 'visible' });
  await expect(page.locator('.selected-count-header')).toHaveText('1');
  await page.locator('button[aria-label="Delete"]').click();
  await expect( page.locator('.card-content')).toContainText('/deleteme.txt');
  const trashResponse = page.waitForResponse(response => response.request().method() === 'POST' && new URL(response.url()).pathname.endsWith('/api/trash'));
  await page.locator('button[aria-label="Confirm-Delete"]').click();
  await checkForNotification(page, "In recycle bin");
  const moved = await (await trashResponse).json();
  const restoredPath = `/restored-${moved.operation_id}.txt`;
  expect(moved.state).toBe('trashed');
  await expect(page.locator('a[aria-label="deleteme.txt"]')).toHaveCount(0);

  // Seed a different occupant through the normal authenticated upload API.
  const occupant = await page.request.post(`/api/resources?${new URLSearchParams({ source: moved.source, path: '/deleteme.txt' })}`, { data: 'new synthetic occupant' });
  expect(occupant.status()).toBe(200);
  await page.getByRole('link', { name: 'Recycle bin', exact: true }).click();
  const row = page.getByRole('row').filter({ hasText: moved.operation_id });
  await expect(row).toContainText('In recycle bin');
  await row.getByRole('button', { name: 'Restore', exact: true }).click();
  const form = page.locator('.trash-restore');
  const conflictResponse = page.waitForResponse(response => response.request().method() === 'POST' && new URL(response.url()).pathname.endsWith('/restore'));
  const checkedAttempt = page.waitForResponse(response => {
    const url = new URL(response.url());
    return response.request().method() === 'GET' && url.pathname.endsWith(`/trash/${moved.operation_id}`) && url.searchParams.has('restore_operation_id');
  });
  await form.getByRole('button', { name: 'Confirm', exact: true }).click();
  expect((await conflictResponse).status()).toBe(409);
  await expect(page.locator('.trash-message')).toContainText('destination already exists');
  expect((await (await checkedAttempt).json()).restore_attempt.error_code).toBe('target_exists');
  await expect(form).toBeVisible();
  await expect(page.getByLabel('Destination path including file name')).toBeEditable();
  await form.getByRole('button', { name: 'Choose a restore folder' }).click();
  await page.locator('div[aria-label="pathPicker-prompt"] .listing-item[aria-label="myfolder"]').click();
  await page.locator('div[aria-label="pathPicker-prompt"] button[aria-label="Select"]').click();
  await expect(page.getByLabel('Destination path including file name')).toHaveValue('/myfolder/deleteme.txt');
  await page.getByLabel('Destination path including file name').fill(restoredPath);
  await page.locator('.trash-restore').getByRole('button', { name: 'Confirm', exact: true }).click();
  await expect(form).toHaveCount(0);
  await expect(row).toHaveCount(0);
  await page.locator('.trash-filters select').filter({has: page.locator('option[value="restored"]')}).selectOption('restored');
  await expect(row).toContainText('Restored');
  const restored = await page.request.get(`/api/resources?${new URLSearchParams({ source: moved.source, path: restoredPath, checksum: 'sha256' })}`);
  expect(restored.status()).toBe(200);
  expect((await restored.json()).checksums.sha256).toBe(moved.sha256);
  const protectedOccupant = await page.request.get(`/api/resources?${new URLSearchParams({ source: moved.source, path: '/deleteme.txt', content: 'true' })}`);
  expect((await protectedOccupant.json()).content).toBe('new synthetic occupant');
  // This suite runs Firefox: its deliberate 409 produces one failed response,
  // without Chromium's additional network console error.
  checkForErrors(0, 1);
})

test("directory deletion requires a second confirmation and never sends a permanent delete", async({ page, checkForErrors }) => {
  await page.goto('/files/');
  await page.locator('a[aria-label="folder#hash"]').click({ button: 'right' });
  await page.locator('button[aria-label="Delete"]').click();
  const mutations: string[] = [];
  page.on('request', request => { if (request.method() === 'DELETE' || (request.method() === 'POST' && new URL(request.url()).pathname.startsWith('/api/trash'))) mutations.push(request.method()); });
  await page.locator('button[aria-label="Confirm-Delete"]').click();
  await expect(page.locator('.folder-preview')).toContainText('Recycle');
  await expect(page.getByRole('button', {name: 'Confirm-Directory-Recycle'})).toBeEnabled();
  expect(mutations).toEqual([]);
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(page.locator('a[aria-label="folder#hash"]')).toBeVisible();

  // Verify a separately confirmed directory operation on disposable files,
  // including two nested paths and a restore with no pre-existing parents.
  const dir = `recycle-demo-${Date.now()}`;
  for (const name of ['a.txt', 'sub/b.txt']) {
    const params = new URLSearchParams({ source: GENERAL_COPY_SOURCE, path: `/${dir}/${name}` });
    const create = await page.request.post(`/api/resources?${params}`, { data: name });
    expect(create.status()).toBe(200);
  }
  await page.reload();
  await page.locator(`a[aria-label="${dir}"]`).click({ button: 'right' });
  await page.locator('button[aria-label="Delete"]').click();
  await page.locator('button[aria-label="Confirm-Delete"]').click();
  await expect(page.locator('.folder-preview')).toContainText('Recycle 2 files');
  expect(mutations).toEqual([]);
  await page.locator('button[aria-label="Confirm-Directory-Recycle"]').click();
  await checkForNotification(page, "In recycle bin");
  await expect(page.locator(`a[aria-label="${dir}"]`)).toHaveCount(0);
  expect(mutations).toEqual(['POST']);
  await page.getByRole('link', { name: 'Recycle bin', exact: true }).click();
  await page.locator('.trash-query input').fill(dir);
  await page.locator('.trash-filters button[type="submit"]').click();
  await expect(page.locator('.trash-table-wrap tbody tr')).toHaveCount(2);
  await page.locator('.trash-table-wrap thead input[type="checkbox"]').check();
  await page.getByRole('button', { name: 'Restore selected (2)' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Confirm', exact: true }).click();
  await expect(page.locator('.trash-message')).toContainText('Restored 2 files. 0 need attention.');
  for (const name of ['a.txt', 'sub/b.txt']) {
    const params = new URLSearchParams({ source: GENERAL_COPY_SOURCE, path: `/${dir}/${name}`, content: 'true' });
    const restored = await page.request.get(`/api/resources?${params}`);
    expect(restored.status()).toBe(200);
    expect((await restored.json()).content).toBe(name);
  }
  expect(mutations).not.toContain('DELETE');
  checkForErrors();
})

test("delete nested file prompt", async({ page, checkForErrors }) => {
  await page.goto("/files/playwright%20%2B%20files/folder%23hash/");
  await expect(page).toHaveTitle("Graham's Filebrowser - Files - folder#hash");
  await page.locator('a[aria-label="file#.sh"]').waitFor({ state: 'visible' });
  await page.locator('a[aria-label="file#.sh"]').click({ button: "right" });
  await page.locator('.selected-count-header').waitFor({ state: 'visible' });
  await expect(page.locator('.selected-count-header')).toHaveText('1');
  await page.locator('button[aria-label="Delete"]').click();
  await expect(page.locator('.card-content')).toContainText('/folder#hash/file#.sh');
  checkForErrors();
})
