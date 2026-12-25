import { reactive } from "vue";
import i18n from "@/i18n";
import { randomUuid } from "@/utils/randomUuid";
import { resourcesApi } from "@/api";
import { mutations, state } from "@/store";
import { getters } from "@/store/getters";

/**
 * Accumulates every directory entry from a FileSystemDirectoryReader.
 *
 * Chromium and Safari cap DirectoryReader.readEntries() at roughly one batch
 * (often 100 entries) per call — callers must loop until a batch is empty.
 *
 * @param {FileSystemDirectoryReader} reader
 * @param {string} [debugLabel] optional path/name for diagnostic logs
 * @returns {Promise<FileSystemEntry[]>}
 */
export async function readAllDirectoryEntries(reader, debugLabel = "") {
  /** @type {FileSystemEntry[]} */
  const all = [];
  let nonemptyBatches = 0;

  /** @type {FileSystemEntry[]} */
  let batch = await new Promise((resolve, reject) => {
    reader.readEntries(resolve, reject);
  });

  while (batch.length > 0) {
    nonemptyBatches++;
    all.push(...batch);
    batch = await new Promise((resolve, reject) => {
      reader.readEntries(resolve, reject);
    });
  }

  if (nonemptyBatches > 1 || all.length > 100) {
    const suffix =
      debugLabel !== ""
        ? ` (${debugLabel})`
        : "";
    console.info(
      `[FileBrowser upload] directory listing${suffix}: ${nonemptyBatches} readEntries batches — collected ${all.length} entries (multiple batches indicate a directory with > ~100 immediate children)`
    );
  }

  return all;
}

class UploadManager {
  constructor() {
    this.queue = reactive([]);
    this.activeUploads = 0;
    this.nextId = 0;
    this.isOverallPaused = false;
    this.hadActiveUploads = false;
    this.onConflict = () => {};
    this.progressTimeouts = new Map(); // Track progress timeouts per upload ID
    this.PROGRESS_TIMEOUT_MS = 10000; // 10 seconds without progress = pause
  }

  setOnConflict(handler) {
    this.onConflict = handler;
  }

  async add(basePath, items, overwrite = false) {
    // Handle undefined/null basePath
    if (!basePath) {
      basePath = "/";
    }
    if (basePath.slice(-1) !== "/") {
      basePath += "/";
    }

    // Never store an answer on the manager. Each prompt owns its pending
    // selection, even if another batch is queued before the answer arrives.
    const source = state.req?.source;
    const shareHash = getters.isShare() ? state.shareInfo?.hash : null;
    // A drop may explicitly target a different folder from the visible one.
    // An unseen name must go through the server's no-replace check.
    const current = (state.req?.path || "/").replace(/\/+$/, "");
    const existing = new Set(basePath.replace(/\/+$/, "") === current
      ? (state.req?.items || []).map(row => row.name) : []);
    const approved = new Set();
    const prepare = batch => {
      const top = new Set(batch.filter(item => item.relativePath?.includes("/"))
        .map(item => item.relativePath.split("/")[0]));
      const folder = [...top].find(name => !overwrite && !approved.has(name) && existing.has(name));
      if (!folder) return this.enqueue(basePath, batch, source, shareHash, approved, overwrite);
      let settled = false;
      this.onConflict(answer => {
        if (settled) return;
        settled = true;
        if (answer === true) {
          approved.add(folder);
          return prepare(batch);
        }
        const name = answer?.rename?.trim();
        if (!name || [".", ".."].includes(name) || /[/\\]/.test(name) || top.has(name) || existing.has(name)) return;
        const renamed = batch.map(item => item.relativePath?.startsWith(`${folder}/`)
          ? { ...item, relativePath: `${name}${item.relativePath.slice(folder.length)}` }
          : item);
        return prepare(renamed);
      }, folder, [...new Set([...existing, ...top])]);
    };
    return prepare(Array.from(items));
  }

  enqueue(basePath, items, source, shareHash, approved, overwrite) {
    const dirs = new Set();
    for (const item of items) {
      if (item.relativePath) {
        const pathParts = item.relativePath.split("/");
        pathParts.pop(); // Grab the directory path by removing the filename.

        let currentPath = "";
        for (const part of pathParts) {
          currentPath += `${part}/`;
          dirs.add(currentPath);
        }
      }
    }

    const newUploads = [];
    // Keep parent identity local to this selection, even for two drops at the
    // same path. Independent branches can still use the concurrency limit.
    const parents = new Map();
    const parentOf = path => parents.get(path.slice(0, path.lastIndexOf("/") + 1));

    if (dirs.size > 0) {
      // Build parents before linking descendants.
      const sortedDirs = [...dirs].sort();

      for (const dir of sortedDirs) {
        const pathParts = dir.slice(0, -1).split("/");
        const dirName = pathParts[pathParts.length - 1];

        const upload = {
          id: this.nextId++,
          name: dirName,
          size: 0,
          progress: 0,
          status: "pending",
          type: "directory",
          parent: parentOf(dir.slice(0, -1)),
          path: `${basePath}${dir}`,
          source, shareHash,
          overwrite: overwrite || approved.has(pathParts[0]),
        };

        parents.set(dir, upload);
        newUploads.push(upload);
      }
    }

    const fileUploads = Array.from(items).map((item) => {
      const id = this.nextId++;
      const file = item.file;
      const relativePath = item.relativePath || file.name;
      const destinationPath = `${basePath}${relativePath}`;
      const upload = {
        id,
        file,
        name: file.name,
        size: file.size,
        progress: 0,
        chunkOffset: 0,
        status: "pending", // pending, uploading, paused, completed, error
        xhr: null,
        path: destinationPath,
        parent: parentOf(relativePath),
        source, shareHash,
        overwrite: overwrite || (relativePath.includes("/") && approved.has(relativePath.split("/")[0])),
        lastProgressTime: null, // Track when progress was last updated
        connectionIssue: false, // Flag for connection-related issues
      };
      return upload;
    });

    const dirCount = newUploads.length;
    if (fileUploads.length >= 50) {
      console.info(
        `[FileBrowser upload] add(): ${fileUploads.length} file job(s), ${dirCount} directory job(s) → base ${basePath}`
      );
    }

    newUploads.push(...fileUploads);
    this.queue.push(...newUploads);

    this.processQueue();
    return newUploads;
  }

  async processQueue() {
    if (this.isOverallPaused) {
      return;
    }

    const maxConcurrent = state.user?.fileLoading?.maxConcurrentUpload || 3;
    while (this.activeUploads < maxConcurrent) {
      const upload = this.nextPending();
      if (!upload) break;
      this.start(upload.id);
    }

    // Update isUploading state based on whether there are active or pending uploads
    const hasActiveOrPending = this.activeUploads > 0 || !!this.nextPending();
    mutations.setIsUploading(hasActiveOrPending);

    // Only reload when we transition from having active uploads to having none
    if (this.hadActiveUploads && !hasActiveOrPending) {
      // Only reload if there are no errors or conflicts - keep prompt open so users can see and retry
      const hasErrorsOrConflicts = this.queue.some((item) =>
        item.status === "error" || item.status === "conflict"
      );
      if (!hasErrorsOrConflicts) {
        mutations.setReload(true);
      }
      this.hadActiveUploads = false; // Reset the flag
    }
  }

  start(id) {
    const upload = this.findById(id);
    if (upload?.status !== "pending" || (upload.parent && upload.parent.status !== "completed")) {
      console.log(
        `upload.js: Cannot start upload for id ${id}. Status is not 'pending' or upload not found.`,
        upload
      );
      return;
    }

    if (upload.type === "directory") {
      this.startDirectoryUpload(upload);
    } else {
      this.startFileUpload(upload);
    }
  }

  async startDirectoryUpload(upload) {
    this.activeUploads++;
    this.hadActiveUploads = true; // Mark that we've had active uploads
    upload.status = "uploading";

    try {
      if (upload.shareHash) {
        await resourcesApi.postPublic(upload.shareHash, upload.path, new Blob([]), upload.overwrite, undefined, {}, true);
      } else {
        await resourcesApi.post(upload.source, upload.path, new Blob([]), upload.overwrite, undefined, {}, true);
      }

      upload.status = "completed";
      upload.progress = 100;
    } catch (err) {
      await this.handleUploadError(upload, err);
    } finally {
      this.activeUploads--;
      this.processQueue();
    }
  }

  async startFileUpload(upload) {
    this.activeUploads++;
    this.hadActiveUploads = true; // Mark that we've had active uploads
    upload.status = "uploading";

    const chunkSize = this.chunkSizeBytes();

    // Small files use a single tracked chunk too. After a lost response
    // a retry checks the same receipt instead of offering another overwrite.
    try {
      let finalizePartial = false;
      if (upload.uploadId) {
        const result = await this.requestUploadSession(upload, "status");
        if (upload.status !== "uploading") return;
        if (result.state === "completed") {
          this.markCompleted(upload);
          return;
        }
        if (result.state === "failed" || result.state === "cancelled") {
          upload.uploadId = null;
          upload.chunkOffset = 0;
        } else if (result.state === "partial") {
          if (!Number.isSafeInteger(result.offset) || result.offset < 0 || result.offset > upload.size) {
            throw new Error(i18n.global.t("prompts.uploadStatusUnknown"));
          }
          upload.chunkOffset = result.offset;
          // A full temporary file can survive a restart before publication.
          // Finish with an empty chunk at the same offset and verify its receipt.
          finalizePartial = result.offset === upload.size;
        } else if (result.state !== "missing" || upload.chunkOffset !== 0) {
          throw new Error(i18n.global.t("prompts.uploadStatusUnknown"));
        }
      }
      upload.uploadId ||= randomUuid();

      let sendEmpty = upload.size === 0 || finalizePartial;
      while ((sendEmpty || upload.chunkOffset < upload.size) && upload.status === "uploading") {
        sendEmpty = false;
        const offset = upload.chunkOffset;
        const chunk = upload.file.slice(offset, offset + chunkSize);
        const chunkProgress = (percent) => {
          const totalLoaded = offset + (percent / 100) * chunk.size;
          this.updateProgress(upload, upload.size ? Math.round((totalLoaded / upload.size) * 100) : 0);
        };
        const headers = {
          "X-File-Upload-ID": upload.uploadId,
          "X-File-Chunk-Offset": offset,
          "X-File-Total-Size": upload.size,
        };
        const promise = upload.shareHash
          ? resourcesApi.postPublic(upload.shareHash, upload.path, chunk, upload.overwrite, chunkProgress, headers)
          : resourcesApi.post(upload.source, upload.path, chunk, upload.overwrite, chunkProgress, headers);

        upload.xhr = promise.xhr;
        this.startProgressTimeout(upload);
        await promise;
        upload.xhr = null;
        upload.chunkOffset = offset + chunk.size;
      }

      if (finalizePartial && upload.status === "uploading") {
        const result = await this.requestUploadSession(upload, "status");
        if (result.state !== "completed") {
          throw new Error(i18n.global.t("prompts.uploadStatusUnknown"));
        }
      }
      if (upload.status === "uploading") this.markCompleted(upload);
    } catch (err) {
      if (upload.status === "uploading") await this.handleUploadError(upload, err);
    } finally {
      this.clearProgressTimeout(upload.id);
      this.activeUploads--;
      upload.xhr = null;
      this.processQueue();
    }
  }

  markCompleted(upload) {
    upload.status = "completed";
    upload.progress = 100;
    upload.connectionIssue = false;
  }

  async requestUploadSession(upload, action) {
    for (let attempt = 0; ; attempt++) {
      try {
        return await resourcesApi.manageUploadSession(upload, action);
      } catch (error) {
        if (error.status !== 423 || attempt >= 9) throw error;
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
    }
  }

  chunkSizeBytes() {
    let chunkSizeMb = state.user.fileLoading?.uploadChunkSizeMb ?? 5;
    if (chunkSizeMb === 0) {
      chunkSizeMb = 5;
    }
    return chunkSizeMb * 1024 * 1024;
  }

  async pauseAll() {
    this.isOverallPaused = true;
    const jobs = this.queue
      .filter((upload) => upload.status === "uploading")
      .map((upload) => this.pause(upload.id));
    await Promise.all(jobs);
  }

  resumeAll() {
    this.isOverallPaused = false;
    this.queue.forEach((upload) => {
      if (upload.status === "paused") {
        this.resume(upload.id);
      }
    });
    this.processQueue();
  }

  pause(id) {
    const upload = this.findById(id);
    if (upload?.status !== "uploading") return;
    if (upload.type === "directory") {
      // Let mkdir finish once. Pause its waiting children so the resume
      // button remains available even if no file request has started yet.
      for (const job of this.queue) {
        if (job.status === "pending" && job.parent?.id === id) job.status = "paused";
      }
      return;
    }
    upload.status = "paused";
    upload.xhr?.abort();
    this.clearProgressTimeout(id);
  }

  clearProgressTimeout(id) {
    const timeoutId = this.progressTimeouts.get(id);
    if (timeoutId) {
      clearTimeout(timeoutId);
      this.progressTimeouts.delete(id);
    }
  }

  startProgressTimeout(upload) {
    // Clear any existing timeout
    this.clearProgressTimeout(upload.id);

    // Set new timeout to pause if no progress for 10 seconds
    const timeoutId = setTimeout(() => {
      if (upload.status === "uploading") {
        console.log(`Upload ${upload.id} stalled - no progress for ${this.PROGRESS_TIMEOUT_MS}ms, pausing`);
        upload.connectionIssue = true;
        void this.pause(upload.id);
        upload.errorDetails = "Connection stalled - upload paused. Click resume to retry.";
      }
      this.progressTimeouts.delete(upload.id);
    }, this.PROGRESS_TIMEOUT_MS);

    this.progressTimeouts.set(upload.id, timeoutId);
  }

  updateProgress(upload, progress) {
    upload.progress = Math.min(progress, 99);
    upload.lastProgressTime = Date.now();
    upload.connectionIssue = false; // Clear connection issue on successful progress
    // Reset the timeout whenever we get progress
    this.startProgressTimeout(upload);
  }

  resume(id) {
    const upload = this.findById(id);
    if (upload?.status === "paused") {
      this.isOverallPaused = false;
      upload.status = "pending";
      upload.connectionIssue = false; // Clear connection issue on resume
      const progress =
        upload.size > 0 ? (upload.chunkOffset / upload.size) * 100 : 0;
      upload.progress = Math.min(Math.round(progress * 10) / 10, 99);
      this.processQueue();
    }
  }

  async cancel(id) {
    const upload = this.findById(id);
    if (!upload || upload.status === "cancelling") return;
    this.clearProgressTimeout(id);
    if (upload.uploadId && upload.status !== "completed") {
      upload.status = "cancelling";
      upload.xhr?.abort();
      try {
        const result = await this.requestUploadSession(upload, "cancel");
        if (result.state === "completed") {
          this.markCompleted(upload);
          this.processAfterRemoval();
          return;
        }
        if (result.state !== "cancelled" && result.state !== "failed") {
          throw new Error(i18n.global.t("prompts.uploadStatusUnknown"));
        }
        mutations.setReload(true);
      } catch {
        upload.status = "cancelPending";
        return;
      }
    } else {
      upload.xhr?.abort();
    }
    this.removeJob(upload);
    this.processAfterRemoval();
  }

  processAfterRemoval() {
    if (this.isOverallPaused) {
      // Keep waiting siblings resumable. A completed folder cannot resume a queue.
      for (const job of this.queue) {
        if (job.status === "pending") job.status = "paused";
      }
      this.isOverallPaused = this.queue.some(job => job.status === "paused");
    }
    this.processQueue();
  }

  removeJob(upload) {
    // A cancelled or discarded parent must not leave blocked jobs in the queue.
    const removed = new Set([upload.id]);
    if (upload.type === "directory" && upload.status !== "completed") {
      for (const job of this.queue) {
        if (job.parent && removed.has(job.parent.id)) removed.add(job.id);
      }
    }
    for (let i = this.queue.length - 1; i >= 0; i--) {
      if (removed.has(this.queue[i].id)) this.queue.splice(i, 1);
    }
  }

  retry(id, overwrite = false) {
    const upload = this.findById(id);
    if (upload && ["error", "conflict"].includes(upload.status)) {
      upload.overwrite = overwrite;
      upload.status = "pending";
      upload.connectionIssue = false; // Clear connection issue on retry
      upload.progress = 0;
      this.processQueue();
    }
  }

  clearCompleted() {
    let hadCompleted = false;
    for (let i = this.queue.length - 1; i >= 0; i--) {
      const upload = this.queue[i];
      const status = upload.status;
      if (status === "completed") {
        this.clearProgressTimeout(upload.id);
        this.queue.splice(i, 1);
        hadCompleted = true;
      }
      if (state.user.fileLoading?.clearAll) {
        if (status === "error" || status === "conflict" || status === "paused") {
          this.clearProgressTimeout(upload.id);
          this.removeJob(upload);
        }
      }
    }
    if (this.isOverallPaused) this.processAfterRemoval();
    // If we had completed uploads and the queue is now empty, trigger reload
    if (hadCompleted && this.queue.length === 0) {
      mutations.setReload(true);
    }
  }

  findById(id) {
    return this.queue.find((item) => item.id === id);
  }

  nextPending() {
    return this.queue.find(job => job.status === "pending" &&
      (!job.parent || job.parent.status === "completed"));
  }

  async handleUploadError(upload, err) {
    // Check if the error is a 409 Conflict
    if (err?.response?.status === 409) {
      upload.status = "conflict";
      upload.connectionIssue = false;
    } else if (err.message !== "Upload aborted") {
      upload.status = "error";
      
      // Detect connection-related errors
      const isConnectionError = 
        err.message === "Network error" ||
        err.message?.toLowerCase().includes("network") ||
        err.message?.toLowerCase().includes("timeout") ||
        err.message?.toLowerCase().includes("connection") ||
        err.message?.toLowerCase().includes("failed to fetch") ||
        !err.response; // No response usually means network issue
      
      if (isConnectionError) {
        upload.connectionIssue = true;
        upload.errorDetails = `Connection error: ${this.formatErrorMessage(err)}. Click retry to resume.`;
      } else {
        upload.connectionIssue = false;
        upload.errorDetails = this.formatErrorMessage(err);
      }
    } else {
      // Upload was aborted - preserve connectionIssue flag if it was already set
      // (e.g., if we paused due to timeout, keep the connection issue flag)
      const hadConnectionIssue = upload.connectionIssue;
      console.log(`upload.js: Upload aborted for id ${upload.id}`, upload);
      // Only clear connectionIssue if it wasn't already set (user-initiated pause)
      if (!hadConnectionIssue) {
        upload.connectionIssue = false;
      }
    }
  }

  formatErrorMessage(err) {
    if (err?.response) {
      // API error with response
      const status = err.response.status;
      const statusText = err.response.statusText;
      const message = err.response.data?.message || err.response.data?.error || statusText;
      return `${status} ${statusText}: ${message}`;
    } else if (err?.message) {
      // Network error or other error with message
      return err.message;
    } else {
      // Fallback for unknown errors
      return "Unknown error occurred";
    }
  }
}

export const uploadManager = new UploadManager();

// Check for conflicts between items to be uploaded/moved and existing items
export function checkConflict(newItems, existingItems) {
  if (!newItems || !existingItems) {
    return false;
  }

  const existingNames = new Set(existingItems.map(item => item.name));

  return newItems.some(item => {
    const itemName = item.name || item.file?.name;
    return itemName && existingNames.has(itemName);
  });
}
