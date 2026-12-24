import { describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ createApiKey: vi.fn() }));
vi.mock('@/api', () => ({ authApi: mocks }));
vi.mock('@/store', () => ({ mutations: { closeTopPrompt: vi.fn() } }));
vi.mock('@/notify', () => ({ notify: { showSuccessToast: vi.fn(), showError: vi.fn() } }));
vi.mock('@/store/eventBus', () => ({ eventBus: { emit: vi.fn() } }));
vi.mock('@/components/settings/ToggleSwitch.vue', () => ({ default: {} }));
vi.mock('@/components/LoadingSpinner.vue', () => ({ default: {} }));
import CreateApi from './CreateApi.vue';

describe('custom download and organization grants', () => {
  it('starts dedicated tokens as readers, then requests only selected file actions', async () => {
    const user = { api: true, browse: true, download: true, fileOrganize: true, shareDirect: true };
    const form = { customizeToken: true, durationInDays: 1, apiName: 'test', $t: key => key };
    CreateApi.watch.permissions.handler.call(form, user);
    expect(form.localPerms).toEqual({ ...user, api: false, fileOrganize: false, shareDirect: false });
    form.localPerms.fileOrganize = true;
    await CreateApi.methods.createAPIKey.call(form);
    expect(mocks.createApiKey).toHaveBeenCalledWith({ name: 'test', days: 1, minimal: false, permissions: 'browse,download,fileOrganize' });
    expect(user.api).toBe(true);
  });

  it('keeps ordinary defaults and does not request extra permissions', () => {
    const form = {};
    const user = { api: true, create: true, fileOrganize: false, shareDirect: false };
    CreateApi.watch.permissions.handler.call(form, user);
    expect(form.localPerms).toEqual({ api: true, create: true });
  });
});
