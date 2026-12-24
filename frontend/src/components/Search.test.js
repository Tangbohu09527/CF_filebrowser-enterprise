import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@/api', () => ({ toolsApi: { search: vi.fn() }, resourcesApi: {} }));
vi.mock('@/store', () => ({ state: { sources: { current: 'docs' } }, mutations: {}, getters: {} }));
vi.mock('@/router', () => ({ default: {} }));
vi.mock('@/utils/', () => ({ url: {} }));
vi.mock('@/utils/constants', () => ({ globalVars: { minSearchLength: 3 } }));
vi.mock('@/utils/moment', () => ({ utcStartOfDaySecondsFromDateInput: () => null }));
vi.mock('@/utils/filesizes', () => ({ getHumanReadableFilesize: vi.fn() }));
vi.mock('@/components/files/Icon.vue', () => ({ default: {} }));
vi.mock('@/components/LoadingSpinner.vue', () => ({ default: {} }));
vi.mock('@/components/settings/SettingsItem.vue', () => ({ default: {} }));
vi.mock('@/components/settings/ToggleSwitch.vue', () => ({ default: {} }));
vi.mock('./ButtonGroup.vue', () => ({ default: {} }));

import Search from './Search.vue';
import { toolsApi } from '@/api';

function model(value) {
  const t = key => key;
  return { ...Search.data.call({ $t: t }), $t: t, getContext: '/products/', selectedSource: 'docs', value };
}
describe('search status and scope', () => {
  beforeEach(() => vi.resetAllMocks());
  it.each(['米', '主图', '皇宗', '𠀀'])('searches short Han terms in the selected scope: %s', async word => {
    const page = model(word);
    toolsApi.search.mockResolvedValue([]);
    await Search.methods.submit.call(page);
    expect(toolsApi.search).toHaveBeenCalledWith('/products/', ['docs'], word, false, expect.anything());
    expect(page.noneMessage).toBe('search.noResults');
  });
  it('keeps the configured minimum for other terms', async () => {
    await Search.methods.submit.call(model('xy'));
    expect(toolsApi.search).not.toHaveBeenCalled();
  });
  it('shows an index error and clears the spinner', async () => {
    const page = model('test');
    toolsApi.search.mockRejectedValue(new Error('index unavailable'));
    await Search.methods.submit.call(page);
    expect(page.noneMessage).toBe('search.unavailable');
    expect(page.ongoing).toBe(0);
  });
  it('does not allow an earlier response to replace a newer search', async () => {
    const page = model('first');
    let finish;
    toolsApi.search.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
      .mockResolvedValueOnce([{ name: 'second' }]);
    const old = Search.methods.submit.call(page);
    page.value = 'second';
    await Search.methods.submit.call(page);
    finish([{ name: 'stale' }]);
    await old;
    expect(page.results[0].name).toBe('second');
  });
});
