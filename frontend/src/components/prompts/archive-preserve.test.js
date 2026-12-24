import { beforeEach, describe, expect, it, vi } from 'vitest';

const remote = vi.hoisted(() => ({ createArchive: vi.fn(), unarchive: vi.fn() }));
vi.mock('@/api', () => ({ resourcesApi: remote }));
vi.mock('@/store', () => ({
  state: { user: { deleteAfterArchive: true } },
  getters: { isShare: () => false },
  mutations: { setReload: vi.fn(), closeTopPrompt: vi.fn() },
}));
vi.mock('@/notify', () => ({ notify: { showSuccess: vi.fn(), showError: vi.fn() } }));
vi.mock('@/utils', () => ({ url: {} }));
vi.mock('@/utils/url', () => ({ goToItem: vi.fn() }));
vi.mock('@/components/files/FileList.vue', () => ({ default: {} }));
vi.mock('@/components/LoadingSpinner.vue', () => ({ default: {} }));
vi.mock('@/components/settings/ToggleSwitch.vue', () => ({ default: {} }));

import Archive from './Archive.vue';
import Unarchive from './Unarchive.vue';

describe('server archive prompts with legacy delete preferences', () => {
  beforeEach(() => vi.clearAllMocks());

  it('creates an archive without requesting deletion', async () => {
    const model = { ...Archive.data(), canSubmit: true, items: ['/a'], source: 'docs',
      fullDestination: '/out.zip', $t: key => key };
    await Archive.methods.submit.call(model);
    expect(remote.createArchive).toHaveBeenCalledOnce();
    expect(remote.createArchive.mock.calls[0][0].deleteAfter).not.toBe(true);
  });

  it('keeps the original compressed file after extraction', async () => {
    const model = { ...Unarchive.data(), isDirSelection: true, itemPath: '/out.zip',
      itemSource: 'docs', $t: key => key };
    await Unarchive.methods.submit.call(model);
    expect(remote.unarchive).toHaveBeenCalledOnce();
    expect(remote.unarchive.mock.calls[0][0].deleteAfter).not.toBe(true);
  });
});
