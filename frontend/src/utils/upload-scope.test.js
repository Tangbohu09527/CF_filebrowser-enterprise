import { beforeEach, describe, expect, it, vi } from 'vitest';
vi.mock('@/i18n', () => ({ default: { global: { t: key => key } } }));
vi.mock('@/api', () => ({ resourcesApi: { post: vi.fn(), postPublic: vi.fn(), manageUploadSession: vi.fn(), moveCopy: vi.fn() } }));
vi.mock('@/store', () => ({
  state: { user: { fileLoading: {} }, req: { source: 'docs', path: '/', items: [{ name: 'existing' }, { name: 'other' }] } },
  mutations: { closeTopPrompt: vi.fn(), setIsUploading: vi.fn(), setReload: vi.fn() },
}));
vi.mock('@/store/getters', () => ({ getters: { isShare: vi.fn(() => false) } }));
vi.mock('@/utils', () => ({ url: {} }));
vi.mock('@/utils/randomUuid', () => ({ randomUuid: () => 'test-file-uuid' }));
vi.mock('@/notify', () => ({ notify: { showError: vi.fn() } }));
vi.mock('@/store/eventBus', () => ({ eventBus: { emit: vi.fn() } }));
vi.mock('@/components/LoadingSpinner.vue', () => ({ default: {} }));
import { resourcesApi } from '@/api';
import { mutations, state } from '@/store';
import { getters } from '@/store/getters';
import { uploadManager as manager } from './upload';
import Rename from '@/components/prompts/Rename.vue';

function item(relativePath) {
  return { relativePath, file: new File(['contents'], relativePath.split('/').pop()) };
}
describe('upload decisions stay within the selected folder', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    manager.queue.splice(0);
    manager.isOverallPaused = true;
    manager.setOnConflict(resolve => resolve(true));
  });
  it('does not grant an overwrite to unrelated pending or appended items', async () => {
    await manager.add('/', [item('existing/a.jpg'), item('b.jpg')]);
    await manager.add('/', [item('later.jpg')]);
    expect(manager.queue.filter(job => job.overwrite).map(job => job.path)).toEqual(['/existing/', '/existing/a.jpg']);
  });
  it('renames only the pending upload and does not move any server file', async () => {
    manager.setOnConflict((resolve, folder) => {
      expect(folder).toBe('existing');
      resolve({ rename: 'separate' });
    });
    await manager.add('/', [item('existing/a.jpg'), item('b.jpg')]);
    expect(manager.queue.map(job => job.path)).toEqual(['/separate/', '/separate/a.jpg', '/b.jpg']);
    expect(manager.queue.every(job => !job.overwrite)).toBe(true);
  });
  it('asks separately about each folder and keeps the original inputs', async () => {
    const decisions = [];
    manager.setOnConflict((resolve, folder) => {
      decisions.push(folder);
      resolve(folder === 'existing' ? true : { rename: 'new' });
    });
    const other = item('other/b.png');
    await manager.add('/', [item('existing/a.jpg'), other]);
    expect(decisions).toEqual(['existing', 'other']);
    expect(other.relativePath).toBe('other/b.png');
    expect(manager.queue.find(job => job.path === '/new/b.png').overwrite).toBe(false);
  });

  it('uses the local rename callback and never submits a server move', async () => {
    const renameUpload = vi.fn();
    await Rename.methods.submit.call({ item: { type: 'directory', name: 'existing' },
      name: 'renamed', renameUpload, validation: { valid: true }, canRename: true });
    expect(renameUpload).toHaveBeenCalledWith('renamed');
    expect(resourcesApi.moveCopy).not.toHaveBeenCalled();
  });
  it.each(['', 'data'])('queries the same receipt on retry for a small file (%s)', async body => {
    const jobs = await manager.add('/', [{ file: new File([body], 'receipt.txt') }]);
    resourcesApi.post.mockRejectedValueOnce(new Error('Network error'));
    const job = jobs[0];
    await manager.startFileUpload(job);
    expect(job.status).toBe('error');
    expect(job.uploadId).toBe('test-file-uuid');
    resourcesApi.manageUploadSession.mockResolvedValueOnce({ state: 'completed' });
    await manager.startFileUpload(job);
    expect(resourcesApi.manageUploadSession).toHaveBeenCalledWith(job, 'status');
    expect(job.status).toBe('completed');
    expect(resourcesApi.post).toHaveBeenCalledOnce();
  });
  it('keeps a pending commit uncertain without uploading twice', async () => {
    const [job] = await manager.add('/', [item('pending.txt')]);
    job.uploadId = 'test-pending';
    resourcesApi.manageUploadSession.mockResolvedValueOnce({ state: 'committing' });
    await manager.startFileUpload(job);
    expect(job.status).toBe('error');
    expect(resourcesApi.post).not.toHaveBeenCalled();
  });
});

describe('folder ordering and final chunk acknowledgement', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    state.shareInfo = { hash: 'isolated-share' };
    manager.queue.splice(0);
    manager.isOverallPaused = true;
    manager.setOnConflict(() => { throw new Error('prompt without a known conflict'); });
  });

  it.each([false, true])('waits for parents and a conflict decision before sending children (shared=%s)', async shared => {
    getters.isShare.mockReturnValue(shared);
    const post = shared ? resourcesApi.postPublic : resourcesApi.post;
    let fail;
    post.mockResolvedValue('');
    post.mockImplementationOnce(() => new Promise((_, reject) => { fail = reject; }));
    await manager.add('/target/', [item('pack/sub/a.png'), item('separate.jpg')]);
    manager.isOverallPaused = false;
    await manager.processQueue();
    const outstanding = post.mock.calls.map(call => call[1]);
    fail({ response: { status: 409 } });
    await vi.waitFor(() => expect(manager.activeUploads).toBe(0));
    expect(outstanding).toEqual(['/target/pack/', '/target/separate.jpg']);
    expect(post).toHaveBeenCalledTimes(2);
    const parent = manager.queue[0];
    expect(parent.status).toBe('conflict');
    let resolveChild;
    post.mockResolvedValueOnce('').mockImplementationOnce(() => new Promise(resolve => { resolveChild = resolve; }));
    manager.retry(parent.id, true);
    await vi.waitFor(() => expect(resolveChild).toBeTypeOf('function'));
    expect(post.mock.calls.map(call => call[1])).toEqual([
      '/target/pack/', '/target/separate.jpg', '/target/pack/', '/target/pack/sub/',
    ]);
    resolveChild('');
    await vi.waitFor(() => expect(manager.activeUploads).toBe(0));
    expect(post.mock.calls[4][1]).toBe('/target/pack/sub/a.png');
    expect(post.mock.calls[4][3]).toBe(false);
    expect(manager.queue.every(job => job.status === 'completed')).toBe(true);
  });

  it('keeps a child resumable if pause-all happens while its folder is being created', async () => {
    let release;
    resourcesApi.post.mockResolvedValue('').mockImplementationOnce(() => new Promise(resolve => { release = resolve; }));
    await manager.add('/', [item('pack/a.png')]);
    manager.isOverallPaused = false;
    await manager.processQueue();
    await manager.pauseAll();
    release('');
    await vi.waitFor(() => expect(manager.activeUploads).toBe(0));
    expect(manager.queue[1].status).toBe('paused');
    manager.resumeAll();
    await vi.waitFor(() => expect(manager.activeUploads).toBe(0));
    expect(manager.queue.map(job => job.status)).toEqual(['completed', 'completed']);
    expect(resourcesApi.post).toHaveBeenCalledTimes(2);
  });

  it.each(['cancel', 'clear'])('releases pause after %s removes the last waiting child', async action => {
    let release;
    resourcesApi.post.mockResolvedValue('').mockImplementationOnce(() => new Promise(resolve => { release = resolve; }));
    await manager.add('/', [item('pack/a.png')]);
    manager.resumeAll();
    await manager.pauseAll();
    release('');
    await vi.waitFor(() => expect(manager.activeUploads).toBe(0));
    expect(manager.queue.map(job => job.status)).toEqual(['completed', 'paused']);
    if (action === 'cancel') {
      await manager.cancel(manager.queue[1].id);
    } else {
      state.user.fileLoading.clearAll = true;
      try { manager.clearCompleted(); } finally { delete state.user.fileLoading.clearAll; }
    }
    expect(manager.isOverallPaused).toBe(false);
    expect(mutations.setIsUploading).toHaveBeenLastCalledWith(false);
    await manager.add('/', [item('next.png')]);
    await vi.waitFor(() => expect(manager.queue.at(-1).status).toBe('completed'));
    expect(resourcesApi.post.mock.calls.map(call => call[1])).toEqual(['/pack/', '/next.png']);
  });

  it('keeps other jobs paused until the last cancellation is confirmed', async () => {
    await manager.add('/', [item('a.png'), item('b.png')]);
    const [a, b] = manager.queue;
    a.status = b.status = 'paused';
    b.uploadId = 'session-b';
    await manager.cancel(a.id);
    expect(manager.isOverallPaused).toBe(true);
    expect(resourcesApi.post).not.toHaveBeenCalled();
    resourcesApi.manageUploadSession.mockResolvedValueOnce({ state: 'cancelled' });
    await manager.cancel(b.id);
    expect(manager.queue).toHaveLength(0);
    expect(manager.isOverallPaused).toBe(false);
  });

  it('does not start a queued sibling when the paused upload is cancelled', async () => {
    resourcesApi.post.mockResolvedValueOnce('');
    await manager.add('/', [item('first.png'), item('waiting.png')]);
    manager.queue[0].status = 'paused';
    await manager.cancel(manager.queue[0].id);
    expect(resourcesApi.post).not.toHaveBeenCalled();
    expect(manager.queue[0].status).toBe('paused');
    manager.resumeAll();
    await vi.waitFor(() => expect(manager.queue[0].status).toBe('completed'));
  });

  it('cancels only the blocked branch of this selection', async () => {
    await manager.add('/', [item('new/sub/a.jpg')]);
    await manager.add('/', [item('new/b.jpg')]);
    const first = manager.queue[0];
    first.status = 'conflict';
    await manager.cancel(first.id);
    expect(manager.queue.map(job => job.path)).toEqual(['/new/', '/new/b.jpg']);
  });

  it.each(['completed', 'committing', 'missing', 'partial'])('finishes a full-size partial only with a completed receipt (%s)', async state => {
    const [job] = await manager.add('/', [item('photo.jpg')]);
    job.uploadId = 'prior';
    resourcesApi.manageUploadSession.mockResolvedValueOnce({state: 'partial', offset: job.size})
      .mockResolvedValueOnce({state, offset: job.size});
    resourcesApi.post.mockResolvedValueOnce('');
    await manager.startFileUpload(job);
    expect(resourcesApi.post).toHaveBeenCalledOnce();
    expect(resourcesApi.post.mock.calls[0][2].size).toBe(0);
    expect(resourcesApi.post.mock.calls[0][5]).toMatchObject({
      'X-File-Upload-ID': 'prior', 'X-File-Chunk-Offset': job.size, 'X-File-Total-Size': job.size,
    });
    expect(resourcesApi.manageUploadSession).toHaveBeenCalledTimes(2);
    if (state === 'completed') {
      expect(job.status).toBe('completed');
      expect(job.progress).toBe(100);
    } else {
      expect(job.status).toBe('error');
      expect(job.progress).toBeLessThan(100);
    }
  });
  it.each([-1, 999, undefined])('rejects an invalid saved offset %s', async offset => {
    const [job] = await manager.add('/', [item('document.pdf')]);
    job.uploadId = 'prior';
    resourcesApi.manageUploadSession.mockResolvedValueOnce({state: 'partial', offset});
    await manager.startFileUpload(job);
    expect(job.status).toBe('error');
    expect(resourcesApi.post).not.toHaveBeenCalled();
  });
});
