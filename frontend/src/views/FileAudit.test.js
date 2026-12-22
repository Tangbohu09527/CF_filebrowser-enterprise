import {createApp, nextTick} from 'vue'
import {expect,it,vi} from 'vitest'
import FileAudit from './FileAudit.vue'
vi.mock('@/i18n',()=>({default:{global:{t:key=>key}}}))
const {get,user}=vi.hoisted(()=>({get:vi.fn(),user:{permissions:{admin:true}}}))
vi.mock('@/store',()=>({state:{user}}))
vi.mock('@/api/utils',()=>({fetchJSON:get}))
vi.mock('@/utils/url',()=>({getApiPath:(path,params)=>path+'?'+new URLSearchParams(params)}))
it('renders both paths, filters by actor, and never loads data for a non-admin',async()=>{
  get.mockResolvedValue({items:[{requestId:'1',timestampUtc:'2026-12-01T00:00:00Z',username:'张',action:'file.move',path:'/原图',targetPath:'/详情',result:'success'}]})
  const root=document.createElement('div')
  const app=createApp(FileAudit);app.config.globalProperties.$t=key=>key;app.mount(root)
  await vi.waitFor(()=>expect(root.textContent).toContain('/原图'))
  expect(root.textContent).toContain('/详情')
  const input=root.querySelector('input');input.value='张';input.dispatchEvent(new Event('input'))
  await nextTick();root.querySelector('form').dispatchEvent(new Event('submit',{cancelable:true}))
  await vi.waitFor(()=>expect(decodeURIComponent(get.mock.calls.at(-1)[0])).toContain('actor=张'))
  app.unmount();get.mockClear();user.permissions.admin=false
  const other=createApp(FileAudit);other.config.globalProperties.$t=key=>key;other.mount(root);await nextTick()
  expect(get).not.toHaveBeenCalled();other.unmount()
})
it('keeps the full local end date and the original filters when following the cursor', async () => {
  user.permissions.admin = true
  get.mockReset()
  get.mockResolvedValueOnce({ items: [] })
    .mockResolvedValueOnce({ items: [{ requestId: 'a', timestampUtc: '2026-12-01T12:00:00Z', source: 'source', path: '/商品', result: 'denied' }], nextCursor: 'page-2' })
    .mockResolvedValueOnce({ items: [{ requestId: 'b', timestampUtc: '2026-12-01T09:00:00Z', path: '/复查', result: 'unknown' }] })
  const root = document.createElement('div')
  const app = createApp(FileAudit)
  app.config.globalProperties.$t = key => key
  app.mount(root)
  await vi.waitFor(() => expect(root.textContent).toContain('fileAudit.empty'))
  const dates = root.querySelectorAll('input[type=date]')
  for (const input of dates) {
    input.value = '2026-12-01'
    input.dispatchEvent(new Event('input'))
  }
  root.querySelector('form').dispatchEvent(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.textContent).toContain('fileAudit.denied'))
  dates[0].value = '2026-12-02'
  dates[0].dispatchEvent(new Event('input'))
  root.querySelector('main > button').click()
  await vi.waitFor(() => expect(root.textContent).toContain('fileAudit.unknown'))
  const params = new URL(get.mock.calls.at(-1)[0], 'http://localhost').searchParams
  expect(params.get('from')).toBe(new Date(2026, 11, 1).toISOString())
  expect(params.get('to')).toBe(new Date(2026, 11, 2).toISOString())
  expect(params.get('cursor')).toBe('page-2')
  expect(root.textContent).toContain('/商品')
  expect(root.textContent).toContain('/复查')
  expect(root.querySelector('main > button')).toBeNull()
  app.unmount()
})
