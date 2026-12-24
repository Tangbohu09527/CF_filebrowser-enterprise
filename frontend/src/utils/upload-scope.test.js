import { beforeEach, describe, expect, it, vi } from 'vitest';
vi.mock('@/i18n', () => ({ default: { global: { t: key => key } } }));
vi.mock('@/api', () => ({ resourcesApi: { post: vi.fn(), manageUploadSession: vi.fn(), moveCopy: vi.fn() } }));
vi.mock('@/store', () => ({
  state: { user: { fileLoading: {} }, req: { source: 'docs', path: '/', items: [{ name: 'existing' }, { name: 'other' }] } },
  mutations: { closeTopPrompt: vi.fn(), setIsUploading: vi.fn(), setReload: vi.fn() },
}));
vi.mock('@/store/getters', () => ({ getters: { isShare: () => false } }));
vi.mock('@/utils', () => ({ url: {} }));
vi.mock('@/utils/randomUuid', () => ({ randomUuid: () => 'test-file-uuid' }));
vi.mock('@/notify', () => ({ notify: { showError: vi.fn() } }));
vi.mock('@/store/eventBus', () => ({ eventBus: { emit: vi.fn() } }));
vi.mock('@/components/LoadingSpinner.vue', () => ({ default: {} }));
import { resourcesApi } from '@/api';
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
