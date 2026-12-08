<template>
  <main class="file-audit" v-if="state.user?.permissions?.admin">
    <h1>{{ $t('fileAudit.title') }}</h1>
    <form @submit.prevent="loadPage(false)">
      <label>{{ $t('fileAudit.actor') }}<input v-model.trim="filters.actor"></label>
      <label>{{ $t('fileAudit.folder') }}<input v-model.trim="filters.path" :placeholder="$t('fileAudit.pathHint')"></label>
      <label>{{ $t('fileAudit.action') }}<select v-model="filters.action"><option value="">{{ $t('fileAudit.all') }}</option>
        <option v-for="(label, action) in actions" :key="action" :value="action">{{ label }}</option>
      </select></label>
      <label>{{ $t('fileAudit.from') }}<input type="date" v-model="start"></label><label>{{ $t('fileAudit.to') }}<input type="date" v-model="end"></label>
      <button class="button" :disabled="busy">{{ $t('fileAudit.query') }}</button>
    </form>
    <p v-if="error" role="alert">{{ error }}</p>
    <table><thead><tr><th>{{ $t('fileAudit.time') }}</th><th>{{ $t('fileAudit.actor') }}</th><th>{{ $t('fileAudit.action') }}</th><th>{{ $t('fileAudit.location') }}</th><th>{{ $t('fileAudit.result') }}</th></tr></thead>
      <tbody><tr v-for="row in rows" :key="row.requestId">
        <td>{{ new Date(row.timestampUtc).toLocaleString() }}</td>
        <td>{{ row.username || row.authMethod }}</td><td>{{ actions[row.action] || row.action }}</td>
        <td>{{ row.source }} {{ row.path }} <span class="destination" v-if="row.targetPath"> {{ row.targetSource }} {{ row.targetPath }}</span></td>
        <td>{{ results[row.result] || row.result }}</td>
      </tr></tbody>
    </table>
    <p v-if="!busy && !error && !rows.length">{{ $t('fileAudit.empty') }}</p>
    <button v-if="cursor" class="button" :disabled="busy" @click="loadPage(true)">{{ $t('fileAudit.more') }}</button>
  </main>
</template>
<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { state } from '@/store'
import i18n from '@/i18n'
import { getApiPath } from '@/utils/url'
import { fetchJSON } from '@/api/utils'
const actions = computed(() => ({ 'file.upload': i18n.global.t('fileAudit.upload'),'file.modify': i18n.global.t('fileAudit.modify'),'file.mkdir': i18n.global.t('fileAudit.mkdir'),'file.move': i18n.global.t('fileAudit.move'),'file.rename': i18n.global.t('fileAudit.rename'),'file.copy': i18n.global.t('fileAudit.copy'),'file.delete': i18n.global.t('fileAudit.delete'),'file.trash': i18n.global.t('fileAudit.trash'),'file.restore': i18n.global.t('fileAudit.restore'),'file.purge': i18n.global.t('fileAudit.purge'),'archive.create': i18n.global.t('fileAudit.create'),'archive.extract': i18n.global.t('fileAudit.extract'),'webdav.write': i18n.global.t('fileAudit.write'),'onlyoffice.save': i18n.global.t('fileAudit.save') }))
const results = computed(() => ({success: i18n.global.t('fileAudit.success'), failed: i18n.global.t('fileAudit.failed'), denied: i18n.global.t('fileAudit.denied'), unknown: i18n.global.t('fileAudit.unknown'),cancelled: i18n.global.t('fileAudit.cancelled')}))
const filters=reactive({actor:'',path:'',action:''})
const start=ref(''),end=ref(''),cursor=ref(''),rows=ref([]),error=ref(''),busy=ref(false)
let currentQuery={}
async function loadPage(more) {
  if (busy.value || !state.user?.permissions?.admin) return
  busy.value=true; error.value=''
  try {
    if (!more) {
      rows.value=[];cursor.value=''
      currentQuery=Object.fromEntries(Object.entries(filters).filter(([,v])=>v))
      if (start.value) currentQuery.from=new Date(start.value+'T00:00:00').toISOString()
      if (end.value) {
        const nextDay=new Date(end.value+'T00:00:00')
        nextDay.setDate(nextDay.getDate()+1)
        currentQuery.to=nextDay.toISOString()
      }
    }
    const data=await fetchJSON(getApiPath('audit',{...currentQuery,...(more?{cursor:cursor.value}:{})}))
    rows.value.push(...data.items);cursor.value=data.nextCursor || ''
  } catch { error.value=i18n.global.t('fileAudit.error') } finally { busy.value=false }
}
onMounted(()=>loadPage(false))
</script>
<style scoped>
.file-audit { padding: 1.5rem; overflow:auto; }
form { display:flex; flex-wrap:wrap; align-items:end; gap:.75rem; margin-block:1rem; }
label { display:grid; gap:.25rem; }
.destination::before { content: '→ '; }
table { width:100%; border-collapse:collapse; }
th,td { text-align:left; padding:.6rem; border-bottom:1px solid var(--divider); overflow-wrap:anywhere; }
</style>
