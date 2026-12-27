import { afterEach, describe, expect, it, vi } from 'vitest';
vi.mock('@/i18n', () => ({ default: { global: { t: (name, values) => [name, values?.succeeded, values?.failed].join(' ') } } }));
vi.mock('@/notify', () => ({ notify: { showError: vi.fn() } }));
vi.mock('@/store', () => ({ state: { shareInfo: {} }, mutations: {} }));
vi.mock('@/utils/constants', () => ({ globalVars: {} }));
vi.mock('@/utils/downloadManager', () => ({ downloadManager: {} }));
vi.mock('@/utils/url.js', () => ({ getApiPath: s => s, getPublicApiPath: s => s }));
vi.mock('@/utils/previewRequests', () => ({ fetchPreviewImage: vi.fn() }));
vi.mock('./utils', () => ({ fetchJSON: vi.fn(), fetchURL: vi.fn(), adjustedData: vi.fn() }));
vi.mock('./trash', () => ({ trashFiles: vi.fn() }));
import { moveCopy, moveCopyPublic } from './resources';

const items = ['a', 'b', 'c'].map(name => ({ name, from: `/${name}`, to: `/dest/${name}` }));
const mixed = { succeeded: [{}], failed: [{ message: 'busy' }, { message: 'unknown' }], failedIndexes: [0, 2], uncertainIndexes: [2] };
function reply(status, data) {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ status, json: async () => data }));
}

describe('clipboard, drag and menu transfers share a checked outcome', () => {
  afterEach(() => vi.unstubAllGlobals());
  it.each([false, true])('rejects partial success and retains only confirmed failures (public=%s)', async shared => {
    reply(207, mixed);
    const api = shared ? moveCopyPublic('demo', items, 'move') : moveCopy(items, 'move');
    await expect(api).rejects.toMatchObject({
      status: 207, retryIndexes: [0], message: expect.stringContaining('partialSuccess 1 2'),
    });
    expect(fetch).toHaveBeenCalledOnce();
  });
  it('accepts a complete receipt', async () => {
    const data = { succeeded: [{}, {}, {}], failed: [] };
    reply(200, data);
    expect(await moveCopy(items, 'copy')).toEqual(data);
  });
  it('never reports incomplete or ambiguous receipts as successful', async () => {
    reply(200, { succeeded: [{}], failed: [] });
    await expect(moveCopy(items)).rejects.toMatchObject({ retryIndexes: [] });
    reply(207, { ...mixed, failedIndexes: [2, 2] });
    await expect(moveCopy(items)).rejects.toMatchObject({ retryIndexes: [] });
  });
  it('does not retry a lost response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
    await expect(moveCopy(items)).rejects.toMatchObject({ retryIndexes: [] });
    expect(fetch).toHaveBeenCalledOnce();
  });
});
