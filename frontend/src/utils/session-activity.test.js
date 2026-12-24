import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { trackWebActivity } from './auth';
import { state } from '@/store';
vi.mock('@/utils/constants', () => ({ globalVars: { noAuth: false } }));
vi.mock('@/store', () => ({
  getters: { isShare: () => false },
  state: { user: { username: 'staff' } },
  mutations: { setSession: vi.fn() },
}));
vi.mock('@/utils/url.js', () => ({ getApiPath: path => path }));
describe('interactive renewal', () => {
  beforeEach(() => { vi.useFakeTimers(); state.user = { username: 'staff' }; });
  afterEach(() => vi.useRealTimers());

  it('does not renew on a timer, raw script events, hidden tabs or logout', async () => {
    const renew = vi.fn().mockResolvedValue(undefined);
    const listeners = new Map();
    const doc = { hidden: true, addEventListener: (name, cb) => listeners.set(name, cb), removeEventListener: name => listeners.delete(name) };
    const stop = trackWebActivity(doc, renew);
    await vi.advanceTimersByTimeAsync(8 * 24 * 3600000);
    const click = listeners.get('pointerdown');
    await click({ isTrusted: true });
    doc.hidden = false;
    await click({ isTrusted: false });
    expect(renew).not.toHaveBeenCalled();
    await click({ isTrusted: true });
    await listeners.get('keydown')({ isTrusted: true });
    expect(renew).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(3600000);
    await listeners.get('wheel')({ isTrusted: true });
    expect(renew).toHaveBeenCalledTimes(2);
    state.user = null;
    await vi.advanceTimersByTimeAsync(3600000);
    await click({ isTrusted: true });
    expect(renew).toHaveBeenCalledTimes(2);
    stop();
    expect(listeners.size).toBe(0);
  });
});
