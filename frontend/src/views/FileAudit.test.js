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
