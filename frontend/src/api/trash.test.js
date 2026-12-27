import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('@/i18n', () => ({ default: { global: { t: (key, values) => `${key} ${values?.operation || ''}` } } }));
vi.mock('@/store', () => ({ state: { user: { id: 71 } } }));
vi.mock('@/utils/url', () => ({ getApiPath: (endpoint, params) => `/api/${endpoint}${params ? `?${new URLSearchParams(params)}` : ''}` }));
vi.mock('./utils', () => ({ fetchJSON: vi.fn() }));

import { fetchJSON } from './utils';
import { state } from '@/store';
import { checkedRestore, previewFolder } from './trash';
import { listTrash, previewTrashPurge, purgeTrash, restoreTrash, setTrashRetention, trashFiles } from './trash';

const file = { source: 'source1', path: '/images/synthetic.jpg', type: 'image/jpeg' };
const key = `filebrowser-trash:71:${file.source}:${file.path}`;

describe('durable Web recycle actions', () => {
  beforeEach(() => {
    localStorage.clear();
    vi.clearAllMocks();
    vi.stubGlobal('crypto', { randomUUID: () => 'synthetic-trash-operation' });
  });
  afterEach(() => vi.unstubAllGlobals());

  it('moves the file through explicit trash POST and persists the ID before sending', async () => {
    fetchJSON.mockImplementation(async (_url, opts) => {
      expect(localStorage.getItem(key)).toBe('synthetic-trash-operation');
      expect(opts.method).toBe('POST');
      expect(JSON.parse(opts.body)).toEqual({ source: file.source, path: file.path, operation_id: 'synthetic-trash-operation' });
      return { state: 'trashed' };
    });
    const result = await trashFiles([file]);
    expect(result.succeeded).toHaveLength(1);
    expect(result.failed).toHaveLength(0);
    expect(fetchJSON.mock.calls[0][0]).toBe('/api/trash');
    expect(localStorage.getItem(key)).toBeNull();
  });

  it('rejects directories and reports partial failure without permanent DELETE', async () => {
    fetchJSON.mockResolvedValue({ state: 'trashed' });
    const result = await trashFiles([file, { source: 'source1', path: '/folder', type: 'directory' }]);
    expect(result.succeeded).toHaveLength(1);
    expect(result.failed).toHaveLength(1);
    expect(result.failed[0].message).toContain('trash.directoriesUnsupported');
    expect(fetchJSON).toHaveBeenCalledTimes(1);
  });

  it('queries an unknown result and never blindly repeats a completed move', async () => {
    fetchJSON.mockRejectedValueOnce(new TypeError('network interrupted'));
    const failed = await trashFiles([file]);
    expect(failed.failed[0].operation_id).toBe('synthetic-trash-operation');
    expect(localStorage.getItem(key)).toBe('synthetic-trash-operation');
    fetchJSON.mockResolvedValueOnce({ state: 'trashed' });
    const retried = await trashFiles([file]);
    expect(retried.succeeded).toHaveLength(1);
    expect(fetchJSON).toHaveBeenCalledTimes(2);
    expect(fetchJSON.mock.calls[1][0]).toContain('/api/trash/synthetic-trash-operation?source=source1');
    expect(fetchJSON.mock.calls[1][1]).toBeUndefined();
  });

  it('can move a file over LAN HTTP without randomUUID', async () => {
    vi.stubGlobal('crypto', { getRandomValues: (bytes) => bytes.fill(255) });
    fetchJSON.mockResolvedValue({ state: 'trashed' });
    const result = await trashFiles([file]);
    expect(result.failed).toEqual([]);
    expect(JSON.parse(fetchJSON.mock.calls[0][1].body).operation_id)
      .toBe('ffffffff-ffff-4fff-bfff-ffffffffffff');
  });

  it('reuses the original ID only after the status query confirms no record', async () => {
    localStorage.setItem(key, 'previous-unknown-operation');
    fetchJSON.mockRejectedValueOnce(Object.assign(new Error('not recorded'), { status: 404 }));
    fetchJSON.mockResolvedValueOnce({ state: 'trashed' });
    const result = await trashFiles([file]);
    expect(result.succeeded).toHaveLength(1);
    expect(JSON.parse(fetchJSON.mock.calls[1][1].body).operation_id).toBe('previous-unknown-operation');
  });

  it('does not re-trash an item restored while the original response was unknown', async () => {
    localStorage.setItem(key, 'previous-unknown-operation');
    fetchJSON.mockResolvedValue({ state: 'restored' });
    const result = await trashFiles([file]);
    expect(result.succeeded).toHaveLength(0);
    expect(result.failed).toHaveLength(1);
    expect(fetchJSON).toHaveBeenCalledTimes(1);
    expect(fetchJSON.mock.calls[0][1]).toBeUndefined();
  });

  it('treats a purged recycle operation as final and never deletes a same-path replacement', async () => {
    localStorage.setItem(key, 'previous-unknown-operation');
    fetchJSON.mockResolvedValue({ state: 'purged' });
    const result = await trashFiles([file]);
    expect(result.succeeded).toHaveLength(0);
    expect(result.failed).toHaveLength(1);
    expect(fetchJSON).toHaveBeenCalledTimes(1);
    expect(fetchJSON.mock.calls[0][1]).toBeUndefined();
    expect(localStorage.getItem(key)).toBeNull();
  });

  it('restores to the explicit target with its persistent restore operation ID', async () => {
    fetchJSON.mockResolvedValue({ state: 'restored' });
    await restoreTrash('source1', 'trash-operation-001', '/images/restored.jpg', 'restore-operation-001');
    const [url, options] = fetchJSON.mock.calls[0];
    expect(url).toBe('/api/trash/trash-operation-001/restore');
    expect(JSON.parse(options.body)).toEqual({ source: 'source1', path: '/images/restored.jpg', restore_operation_id: 'restore-operation-001' });
    await listTrash('source1', 'synthetic', 50);
    expect(fetchJSON.mock.calls[1][0]).toContain('offset=50&limit=50');
  });

  it('uses server-side size sorting and saves retention for the selected Source', async () => {
    fetchJSON.mockResolvedValue({});
    await listTrash('source1', '', 0, 'size');
    expect(fetchJSON.mock.calls[0][0]).toBe('/api/trash?source=source1&query=&offset=0&limit=50&sort=size');
    await setTrashRetention('source1', 30, false);
    const [url, options] = fetchJSON.mock.calls[1];
    expect(url).toBe('/api/trash/retention');
    expect(options.method).toBe('PUT');
    expect(JSON.parse(options.body)).toEqual({ source: 'source1', days: 30, enabled: false });
  });

  it('uses only the previewed IDs when permanently deleting files from a Source', async () => {
    const first = { operation_id: 'first-operation', size: 7 };
    const second = { operation_id: 'second-operation', size: 9 };
    const summary = { total: 2, size: 16, snapshot: 'same-id-set' };
    fetchJSON.mockResolvedValueOnce({ ...summary, items: [first] });
    fetchJSON.mockResolvedValueOnce({ ...summary, items: [second] });
    fetchJSON.mockResolvedValueOnce({ items: [] });
    const preview = await previewTrashPurge('source1');
    expect(preview).toEqual([first, second]);
    expect(fetchJSON.mock.calls[0][0]).toBe('/api/trash/purge/preview?source=source1&offset=0&limit=200');
    expect(fetchJSON.mock.calls[1][0]).toBe('/api/trash/purge/preview?source=source1&offset=1&limit=200');
    await purgeTrash('source1', preview.map(item => item.operation_id));
    const [url, options] = fetchJSON.mock.calls[2];
    expect(url).toBe('/api/trash/purge');
    expect(options.method).toBe('POST');
    expect(JSON.parse(options.body)).toEqual({ source: 'source1', operation_ids: ['first-operation', 'second-operation'] });
  });

  it('rejects a clear preview when the file set changes between pages despite identical count and size', async () => {
    fetchJSON.mockResolvedValueOnce({ total: 2, size: 16, snapshot: 'old-id-set', items: [{ operation_id: 'first-operation', size: 7 }] });
    fetchJSON.mockResolvedValueOnce({ total: 2, size: 16, snapshot: 'new-id-set', items: [{ operation_id: 'second-operation', size: 9 }] });
    await expect(previewTrashPurge('source1')).rejects.toThrow('trash.purgePreviewChanged');
    expect(fetchJSON).toHaveBeenCalledTimes(2);
  });
});

describe('directory recycle and checked restore', () => {
  const doc = { source: 'docs', operation_id: 'trash-demo', path: '/docs/report.txt', state: 'trashed' };
  const attempt = { trash_operation_id: doc.operation_id, operation_id: 'restore-demo', path: doc.path, state: 'failed', error_code: 'target_exists' };
  const folder = { source: 'docs', path: '/docs', type: 'directory' };
  const snapshot = 'a'.repeat(64);
  beforeEach(() => {
    localStorage.clear();
    vi.resetAllMocks();
    state.user.permissions = { admin: true, browse: true, delete: true };
    vi.stubGlobal('crypto', { randomUUID: () => 'restore-demo' });
  });
  afterEach(() => {
    delete state.user.permissions;
    vi.unstubAllGlobals();
  });
  it('does not treat every conflict as an editable duplicate name', async () => {
    fetchJSON.mockRejectedValueOnce({ status: 409 }).mockResolvedValueOnce({ ...doc, restore_attempt: { ...attempt, operation_id: 'different' } });
    expect((await checkedRestore(doc, doc.path)).state).toBe('unknown');
    expect(fetchJSON.mock.calls[1][0]).toContain('restore_operation_id=restore-demo');
    fetchJSON.mockResolvedValueOnce({ ...doc, restore_attempt: attempt });
    expect((await checkedRestore(doc, doc.path)).state).toBe('conflict');
    expect(fetchJSON.mock.calls.filter(([, options]) => options?.method === 'POST')).toHaveLength(1);
  });
  it('allows an immediate rename after checking a definitive collision', async () => {
    fetchJSON.mockRejectedValueOnce({ status: 409 }).mockResolvedValueOnce({ ...doc, restore_attempt: attempt });
    expect((await checkedRestore(doc, doc.path)).state).toBe('conflict');
    vi.stubGlobal('crypto', { randomUUID: () => 'next-restore' });
    const path = '/other/renamed.txt';
    fetchJSON.mockResolvedValueOnce({ ...doc, state: 'restored', restore_attempt: { ...attempt, path, state: 'restored', operation_id: 'next-restore' } });
    expect((await checkedRestore(doc, path)).state).toBe('restored');
    expect(JSON.parse(fetchJSON.mock.calls[2][1].body)).toMatchObject({ create_parents: true, path, restore_operation_id: 'next-restore' });
  });
  it.each(['docs/report.txt', 'docs\\report.txt', '/docs//./report.txt'])('normalizes %s for the request and confirmed 409', async path => {
    fetchJSON.mockRejectedValueOnce({status: 409}).mockResolvedValueOnce({ ...doc, restore_attempt: attempt });
    expect((await checkedRestore(doc, path)).state).toBe('conflict');
    expect(JSON.parse(fetchJSON.mock.calls[0][1].body).path).toBe(doc.path);
    expect(localStorage.length).toBe(0);
  });
  it('matches a previously saved relative path on readback without another write', async () => {
    localStorage.setItem('filebrowser-restore:71:docs:trash-demo', JSON.stringify({id:'restore-demo',path:'docs/report.txt'}));
    fetchJSON.mockResolvedValueOnce({ ...doc, state:'restored', restore_attempt:{ ...attempt,state:'restored' } });
    expect((await checkedRestore(doc,doc.path,true)).state).toBe('restored');
    expect(fetchJSON.mock.calls[0][1]).toBeUndefined();
    expect(localStorage.length).toBe(0);
  });
  it('clears a missing attempt only after a definitive 404 and requires another click', async () => {
    fetchJSON.mockRejectedValueOnce(new TypeError('offline')).mockRejectedValueOnce({status:503});
    expect((await checkedRestore(doc,doc.path)).state).toBe('unknown');
    expect(localStorage.length).toBe(1);
    fetchJSON.mockRejectedValueOnce({status:404});
    expect((await checkedRestore(doc,doc.path,true)).state).toBe('failed');
    expect(localStorage.length).toBe(0);
    expect(fetchJSON.mock.calls.filter(([,opt])=>opt?.method==='POST')).toHaveLength(1);
    vi.stubGlobal('crypto', {randomUUID: () => 'other-restore'});
    fetchJSON.mockResolvedValueOnce({ ...doc, state:'restored', restore_attempt:{ ...attempt,state:'restored',operation_id:'other-restore' } });
    expect((await checkedRestore(doc,doc.path)).state).toBe('restored');
    expect(JSON.parse(fetchJSON.mock.calls[3][1].body).restore_operation_id).toBe('other-restore');
  });
  it.each(['../report.txt', '//host/data', 'C:\\outside\\file', '/'])('does not turn %s into an authorized path', async path => {
    expect((await checkedRestore(doc,path)).state).toBe('failed');
    expect(fetchJSON).not.toHaveBeenCalled();
  });
  it('never turns a WeChat restore into a rename', async () => {
    expect((await checkedRestore({ ...doc, original_only: true }, '/renamed')).state).toBe('failed');
    expect(fetchJSON).not.toHaveBeenCalled();
  });
  it.each(['pending', 'unknown'])('retains a %s receipt across equivalent directory paths', async state => {
    const receipt = { ...folder, operation_id: 'restore-demo', state, files: 2, moved: 0 };
    fetchJSON.mockResolvedValueOnce(receipt);
    const result = await trashFiles([{ ...folder, path: '/docs/', preview: { snapshot } }]);
    expect(result.failed).toHaveLength(1);
    expect(await previewFolder({ ...folder, path: '/docs/' })).toEqual({ checkOnly: true });
    expect(await previewFolder(folder)).toEqual({ checkOnly: true });
    fetchJSON.mockResolvedValueOnce({ ...receipt, state: 'trashed', moved: 2 });
    expect((await trashFiles([folder])).succeeded).toHaveLength(1);
    expect(fetchJSON.mock.calls.map(([, options]) => options?.method || 'GET')).toEqual(['POST', 'GET']);
    expect(fetchJSON.mock.calls[1][0]).toContain('/trash/directories/restore-demo?source=docs');
    expect(localStorage.length).toBe(0);
  });
  it('keeps directory receipts separate and checks unknown results before any replay', async () => {
    fetchJSON.mockResolvedValueOnce({ files: 2, directories: 1, snapshot });
    const preview = await previewFolder(folder);
    fetchJSON.mockRejectedValueOnce(new TypeError('interrupted'));
    const result = await trashFiles([{ ...folder, preview }]);
    expect(result.failed).toHaveLength(1);
    expect(JSON.parse(fetchJSON.mock.calls[1][1].body)).toMatchObject({ snapshot, operation_id: 'restore-demo' });
    fetchJSON.mockResolvedValueOnce({ ...folder, operation_id: 'restore-demo', state: 'trashed', moved: 2 });
    const check = await trashFiles([{ ...folder, preview }]);
    expect(check.succeeded).toHaveLength(1);
    expect(fetchJSON.mock.calls[2][0]).toContain('/trash/directories/restore-demo?source=docs');
    expect(fetchJSON.mock.calls.filter(([, options]) => options?.method === 'POST')).toHaveLength(1);
  });
});
