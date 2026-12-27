import i18n from '@/i18n';
import { state } from '@/store';
import { getApiPath } from '@/utils/url';
import { randomUuid } from '@/utils/randomUuid';
import { fetchJSON } from './utils';

export function listTrash(source, query = '', offset = 0, sort = '', filter = '') {
  const params = { source, query, offset, limit: 50 };
  if (sort) params.sort = sort;
  if (filter) params.state = filter;
  return fetchJSON(getApiPath('trash', params));
}

export function getTrash(source, operationId, restoreId = '') {
  const params = { source };
  if (restoreId) params.restore_operation_id = restoreId;
  return fetchJSON(getApiPath(`trash/${encodeURIComponent(operationId)}`, params));
}

export function restoreTrash(source, operationId, path, restoreOperationId, createParents = false) {
  return fetchJSON(getApiPath(`trash/${encodeURIComponent(operationId)}/restore`), {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source, path, restore_operation_id: restoreOperationId, ...(createParents && { create_parents: true }) }),
  });
}

function restoreKey(item) {
  return `filebrowser-restore:${state.user?.id}:${item.source}:${item.operation_id}`;
}

export function pendingRestore(item) {
  try {
    return JSON.parse(localStorage.getItem(restoreKey(item)) || 'null');
  } catch {
    return { blocked: true };
  }
}

// Match the server's virtual path, including attempts persisted by older UIs.
// Reject physical and parent paths before reducing repeated separators.
function restorePath(value) {
  if (typeof value !== 'string') return null;
  const normalized = value.replace(/\\/g, '/');
  if (!normalized || normalized.startsWith('//') || normalized.includes('\0') || normalized.includes(':')) return null;
  const parts = normalized.split('/').filter(part => part && part !== '.');
  if (!parts.length || parts.includes('..')) return null;
  return `/${parts.join('/')}`;
}

// Only a matching failed attempt proves that the user can choose a different
// destination. A generic 409 can also mean an ID collision or a changed item.
export async function checkedRestore(item, path, checkOnly = false) {
  const key = restoreKey(item);
  const pending = pendingRestore(item);
  if (pending?.blocked || (checkOnly && !pending)) return { state: 'unknown' };
  const target = restorePath(pending ? pending.path : path);
  if (!pending && (!target || (item.original_only && target !== item.path))) return { state: 'failed' };
  const id = pending?.id || randomUuid();
  let result;
  try {
    if (!pending) {
      localStorage.setItem(key, JSON.stringify({ id, path: target }));
      try {
        result = await restoreTrash(item.source, item.operation_id, target, id, !item.original_only);
      } catch (error) {
        if ([400, 403].includes(error.status)) {
          localStorage.removeItem(key);
          return { state: 'failed', message: error.message };
        }
      }
    }
    if (!result) {
      try {
        result = await getTrash(item.source, item.operation_id, id);
      } catch (error) {
        // A missing attempt ends this intent. Never resubmit in this click.
        if (error.status === 404) {
          localStorage.removeItem(key);
          return { state: 'failed' };
        }
        throw error;
      }
    }
    const attempt = result.restore_attempt;
    if (result.source !== item.source || result.operation_id !== item.operation_id ||
        attempt?.operation_id !== id || attempt.trash_operation_id !== item.operation_id || !target || restorePath(attempt.path) !== target) {
      return { state: 'unknown' };
    }
    if (attempt.state === 'restored' && result.state === 'restored') {
      localStorage.removeItem(key);
      return { state: 'restored' };
    }
    if (attempt.state === 'failed' && result.state === 'trashed') {
      localStorage.removeItem(key);
      return { state: attempt.error_code === 'target_exists' ? 'conflict' : 'failed' };
    }
  } catch {
    // Preserve the original ID, including across a closed dialog or reload.
  }
  return { state: 'unknown' };
}

export async function previewTrashPurge(source) {
  const loadPage = offset => fetchJSON(getApiPath('trash/purge/preview', { source, offset, limit: 200 }));
  const firstPage = await loadPage(0);
  const { total, size, snapshot } = firstPage;
  const items = [...firstPage.items];
  while (items.length < total) {
    const page = await loadPage(items.length);
    if (page.total !== total || page.size !== size || page.snapshot !== snapshot || !page.items.length) {
      throw new Error(i18n.global.t('trash.purgePreviewChanged'));
    }
    items.push(...page.items);
  }
  const uniqueIds = new Set(items.map(item => item.operation_id));
  const totalSize = items.reduce((sum, item) => sum + item.size, 0);
  if (!snapshot || items.length !== total || uniqueIds.size !== total || totalSize !== size) {
    throw new Error(i18n.global.t('trash.purgePreviewChanged'));
  }
  return items;
}

export function purgeTrash(source, operationIds) {
  return fetchJSON(getApiPath('trash/purge'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source, operation_ids: operationIds }),
  });
}

export function setTrashRetention(source, days, enabled) {
  return fetchJSON(getApiPath('trash/retention'), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source, days, enabled }),
  });
}

function folderKey(item) {
  return `filebrowser-directory:${state.user?.id}:${item.source}:${item.path.replace(/\/+$/, '')}`;
}

export async function previewFolder(item) {
  const perms = state.user?.permissions;
  if (!perms?.admin || !perms.browse || !perms.delete || item.source === 'wechat-originals') {
    throw new Error(i18n.global.t('trash.directoriesUnsupported'));
  }
  if (localStorage.getItem(folderKey(item))) return { checkOnly: true };
  return fetchJSON(getApiPath('trash/directories/preview', { source: item.source, path: item.path }));
}

async function recycleFolder(item) {
  const t = i18n.global.t;
  const key = folderKey(item);
  const pending = localStorage.getItem(key);
  const id = pending || randomUuid();
  let receipt;
  if (pending) {
    try {
      receipt = await fetchJSON(getApiPath(`trash/directories/${encodeURIComponent(id)}`, { source: item.source }));
    } catch (error) {
      if (error.status === 404) localStorage.removeItem(key);
      throw new Error(t('trash.folderReview', { id }), { cause: error });
    }
  } else {
    if (!item.preview?.snapshot) throw new Error(t('trash.directoriesUnsupported'));
    localStorage.setItem(key, id);
    try {
      receipt = await fetchJSON(getApiPath('trash/directories'), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source: item.source, path: item.path, operation_id: id, snapshot: item.preview.snapshot }),
      });
    } catch (error) {
      if ([400, 403, 404, 409].includes(error.status)) {
        localStorage.removeItem(key);
        throw new Error(error.status === 409 ? t('trash.folderChanged') : error.message, { cause: error });
      }
      throw new Error(t('trash.folderReview', { id }), { cause: error });
    }
  }
  if (receipt?.operation_id !== id || receipt.source !== item.source ||
      receipt.path !== item.path.replace(/\/+$/, '')) throw new Error(t('trash.folderReview', { id }));
  // Incomplete receipts are still the same intent, even after navigation.
  // Keep the ID until we know that the operation finished.
  if (receipt.state === 'trashed') {
    localStorage.removeItem(key);
    return id;
  }
  if (receipt.state === 'partial') {
    localStorage.removeItem(key);
    const reason = receipt.error_code === 'access_denied' ? t('trash.purgeForbidden') : t('trash.folderChanged');
    throw new Error(t('trash.folderPartial', { count: receipt.moved, left: receipt.files - receipt.moved, reason }));
  }
  throw new Error(t('trash.folderReview', { id }));
}

// Persist the request ID before sending. A new click after an unknown response
// first queries the old operation and reuses its ID only when it was not recorded.
export async function trashFiles(items) {
  const result = { succeeded: [], failed: [] };
  for (const item of items) {
    const key = `filebrowser-trash:${state.user?.id}:${item.source}:${item.path}`;
    let operationId;
    try {
      if (item.isDir || item.type === 'directory') {
        const folderId = await recycleFolder(item);
        result.succeeded.push({ ...item, operation_id: folderId });
        continue;
      }
      operationId = localStorage.getItem(key);
      let entry;
      if (operationId) {
        try { entry = await getTrash(item.source, operationId); }
        catch (error) { if (error.status !== 404) throw error; }
      } else {
        operationId = randomUuid();
        localStorage.setItem(key, operationId);
      }
      if (!entry) {
        entry = await fetchJSON(getApiPath('trash'), {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ source: item.source, path: item.path, operation_id: operationId }),
        });
      }
      if (entry.state === 'trashed') {
        localStorage.removeItem(key);
        result.succeeded.push({ ...item, operation_id: operationId });
      } else {
        if (['restored', 'purged', 'failed', 'manual_reconciliation'].includes(entry.state)) localStorage.removeItem(key);
        throw new Error(i18n.global.t('trash.reviewOperation', { operation: operationId, state: entry.state }));
      }
    } catch (error) {
      // Definitive authorization/validation failures cannot have started a move.
      if ([400, 403].includes(error.status)) localStorage.removeItem(key);
      const message = operationId && ![400, 403].includes(error.status)
        ? `${error.message} ${i18n.global.t('trash.reviewOperation', { operation: operationId, state: 'unknown' })}`
        : error.message;
      result.failed.push({ ...item, operation_id: operationId, message });
    }
  }
  return result;
}
