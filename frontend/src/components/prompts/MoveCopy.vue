<template>
  <div class="card-content">
    <!-- Loading spinner overlay -->
    <!-- changed to v-show (for keep the loading spinner), otherwise the path showed in the prompt will be always "/" -->
    <div v-show="isLoading" class="loading-content">
      <LoadingSpinner size="small" mode="placeholder" />
      <p class="loading-text">{{ $t("prompts.operationInProgress") }}</p>
    </div>
    <div v-show="!isLoading">
      <PathPickerButton
        v-if="!isShareContext"
        v-model:path="destPath"
        v-model:source="destSource"
        class="move-copy-path-picker"
        :show-files="false"
        :show-folders="true"
        :placeholder="$t('sidebar.chooseSource')"
        @navigate="syncFileListFromPicker"
      />
      <file-list
        ref="fileList"
        :hide-path-chrome="!isShareContext"
        @update:selected="updateDestination"
      >
      </file-list>
    </div>
  </div>
  <div class="card-actions split-buttons" >
    <button
      type="button"
      v-if="canCreateFolder && showNewDirInput"
      class="button button--flat"
      @click="cancelNewDir"
      :aria-label="$t('general.cancel')"
      :title="$t('general.cancel')"
    >
      {{ $t("general.cancel") }}
    </button>
    <button
      type="button"
      v-if="canCreateFolder && !showNewDirInput"
      class="button button--flat"
      @click="createNewDir"
      :aria-label="$t('files.newFolder')"
      :title="$t('files.newFolder')"
    >
      <span>{{ $t("files.newFolder") }}</span>
    </button>
    <input v-if="showNewDirInput" ref="newDirInput" class="input new-dir-input" :class="{ 'form-invalid': !isDirNameValid }"
    v-model.trim="newDirName" :placeholder="$t('prompts.newDirMessage')" @keydown.enter="handleEnter" />
    <button
      type="button"
      v-else :disabled="destContainsSrc"
      class="button button--flat"
      @click="performOperation"
      :aria-label="operation === 'move' ? $t('general.move') : $t('general.copy')"
      :title="operation === 'move' ? $t('general.move') : $t('general.copy')"
    >
      {{ operation === 'move' ? $t('general.move') : $t('general.copy') }}
    </button>
    <button
      type="button"
      v-if="showNewDirInput"
      class="button button--flat"
      @click="createDirectory"
      :disabled="!newDirName || !isDirNameValid"
    >
      {{ $t("general.create") }}
    </button>
  </div>
</template>

<script>
import { mutations, state, getters } from "@/store";
import FileList from "../files/FileList.vue";
import { resourcesApi } from "@/api";
import * as upload from "@/utils/upload";
import { url } from "@/utils";
import { notify } from "@/notify";
import { goToItem } from "@/utils/url";
import LoadingSpinner from "@/components/LoadingSpinner.vue";
import PathPickerButton from "@/components/files/PathPickerButton.vue";
import { eventBus } from '@/store/eventBus';

export default {
  name: "move-copy",
  components: { FileList, LoadingSpinner, PathPickerButton },
  props: {
    operation: {
      type: String,
      required: true,
      validator: (value) => ["move", "copy"].includes(value),
    },
    // When true, immediately shows loading state (for drag and drop operations)
    operationInProgress: {
      type: Boolean,
      default: false,
    },
    items: {
      type: Array,
      default: null,
    },
  },
  data: () => ({
    current: window.location.pathname,
    destPath: "/", // Start at root of selected source
    destSource: null, // Will be set by FileList component
    localItems: [], // Will hold the items to operate on
    isLoading: false, // Track loading state for spinner
    showNewDirInput: false, // When true will replace the new folder button with a input field
    newDirName: "",
  }),
  computed: {
    destContainsSrc() {
      if (!this.destPath) {
        return false; // If dest is not set, we can't check containment
      }
      // Add null checks to prevent undefined errors
      if (!this.localItems || this.localItems.length === 0) {
        return false;
      }
      const itemPath = this.localItems[0]?.from;
      if (!itemPath) {
        return false; // If itemPath is undefined, we can't check containment
      }
      // For different sources, allow move to root path
      if (this.destSource !== this.localItems[0]?.fromSource) {
        return false;
      }
      // For move, prevent moving to the same directory, but for copy allow it.
      if (this.operation === "move") {
        const parentDir = `${url.removeLastDir(itemPath)}/`;
        // Only disable if moving to the exact same directory
        if (this.destPath === parentDir) {
          return true;
        }
      }
      // Prevent move/copy into itself or subdirectories (into itself too)
      return this.destPath.startsWith(`${itemPath}/`) || this.destPath === itemPath;
    },
    canCreateFolder() {
      const perms = getters.permissions();
      return !!perms?.create;
    },
    isDirNameValid() {
      return this.validateDirName(this.newDirName);
    },
    isShareContext() {
      return getters.isShare();
    },
  },
  mounted() {
    // If props.items is provided, use it. Otherwise use state
    if (this.items && this.items.length > 0) {
      this.localItems = this.items.map(item => ({
        from: item.path,
        fromSource: item.source,
        name: item.name,
      }));
    } else if (state.isSearchActive) {
      // Add null checks to prevent undefined values
      if (state.selected?.[0]?.path) {
        this.localItems = [
          {
            from: state.selected[0].path,
            fromSource: state.selected[0].source,
            name: state.selected[0].name,
          },
        ];
      }
    } else {
      if (state.selected && state.req?.items) {
        for (const item of state.selected) {
          const reqItem = state.req.items[item];
          if (reqItem?.path) {
            this.localItems.push({
              from: reqItem.path,
              fromSource: state.req.source,
              name: reqItem.name,
            });
          }
        }
      }
    }
    if (this.operationInProgress) {
      this.isLoading = true;
    }
  },
  methods: {
    syncFileListFromPicker() {
      this.$nextTick(() => {
        if (this.$refs.fileList && this.destSource && this.destPath) {
          this.$refs.fileList.jumpTo(this.destSource, this.destPath);
        }
      });
    },
    createNewDir() {
      this.showNewDirInput = true;
      this.newDirName = "";
      // Focus the new dir input automatically
      this.$nextTick(() => {
        this.$refs.newDirInput.focus();
      });
    },
    validateDirName(value) {
      // Check if a folder with the same name already exists in current directory
      if (this.$refs.fileList?.items) {
        const currentItems = this.$refs.fileList.items.filter(item => item.name !== '..');
        return !currentItems.some(item => item.name.toLowerCase() === value.toLowerCase());
      }
      return true;
    },
    cancelNewDir() {
      // Clicking cancel will return the buttons to their normal state
      this.showNewDirInput = false;
      this.newDirName = "";
    },
    handleEnter(event) {
      // Trigger create if you press enter instead of move/copy
      event.stopPropagation();
      event.preventDefault();
      if (this.newDirName && this.isDirNameValid) {
        this.createDirectory();
      }
    },
    async createDirectory() {
      if (!this.newDirName || !this.isDirNameValid) return;
      try {
        this.isLoading = true;
        // Get current navigation from FileList
        const currentPath = this.$refs.fileList.path;
        const currentSource = this.$refs.fileList.source;
        const fullPath = currentPath.endsWith('/') ? `${currentPath + this.newDirName}/` : `${currentPath}/${this.newDirName}/`;
        if (getters.isShare()) {
          await resourcesApi.postPublic(state.shareInfo?.hash, fullPath, "", false, undefined, {}, true);
        } else {
          await resourcesApi.post(currentSource, fullPath, "", false, undefined, {}, true);
        }
        // Refresh the file list while keeping the current navigation that we did in the prompt
        if (getters.isShare()) {
          resourcesApi.fetchFilesPublic(currentPath, state.shareInfo?.hash)
            .then((req) => this.$refs.fileList.fillOptions(req, true));
        } else {
          resourcesApi.fetchFiles(currentSource, currentPath)
            .then((req) => this.$refs.fileList.fillOptions(req, true));
        }
        // Clicking create will also return the buttons to their normal state
        mutations.setReload(true);
        this.showNewDirInput = false;
        this.newDirName = "";
      } catch (error) {
        console.error('Error creating directory:', error);
      } finally {
        this.isLoading = false;
      }
    },
    updateDestination(pathOrData) {
      // Handle both old format (just path) and new format (object with path and source)
      if (typeof pathOrData === 'string') {
        this.destPath = pathOrData;
        // For backward compatibility, keep the current source
        // This will be updated when FileList is modified to emit both
      } else if (pathOrData?.path) {
        this.destPath = pathOrData.path;
        // Update destSource from FileList's selection
        this.destSource = pathOrData.source;
      }
    },
    performOperation: async function (event) {
      event.preventDefault();
      if (this.isLoading || !this.localItems.length) return;
      this.isLoading = true; // Show loading spinner
      try {
        // Ensure destination source is set
        if (!this.destSource) {
          // If no destination source yet, use the source from the first item (or current source)
          this.destSource = this.localItems[0]?.fromSource || state.req.source;
        }
        // Build items with destination paths
        const itemsToProcess = this.localItems.map(item => {
          // Ensure proper path construction without double slashes
          const destPath = this.destPath.endsWith('/') ? this.destPath : `${this.destPath}/`;
          return {
            ...item,
            to: destPath + item.name,
            toSource: this.destSource,
          };
        });
        const destination = getters.isShare()
          ? await resourcesApi.fetchFilesPublic(this.destPath, state.shareInfo?.hash)
          : await resourcesApi.fetchFiles(this.destSource, this.destPath);
        if (upload.checkConflict(itemsToProcess, destination.items)) {
          mutations.showPrompt({
            name: "replace-rename", pinned: true,
            props: { isSameFile: itemsToProcess.some(item => item.from === item.to && item.fromSource === item.toSource) },
            confirm: async (evt, option) => {
              evt.preventDefault();
              mutations.closeTopPrompt();
              await this.transferItems(itemsToProcess, option === "overwrite", option === "rename");
            },
          });
          return;
        }
        await this.transferItems(itemsToProcess, false, false);
      } catch (error) {
        notify.showError(error.message || this.$t("prompts.operationFailed"));
      } finally {
        this.isLoading = false;
      }
    },
    async transferItems(items, overwrite, rename) {
      this.isLoading = true;
      try {
        if (getters.isShare()) {
          await resourcesApi.moveCopyPublic(state.shareInfo.hash, items, this.operation, overwrite, rename);
        } else {
          await resourcesApi.moveCopy(items, this.operation, overwrite, rename);
        }
        mutations.closeTopPrompt();
        if (getters.isPreviewView() && this.operation === "move" &&
            items.some(item => item.from === state.req?.path && item.fromSource === state.req?.source)) {
          eventBus.emit('itemsMoved');
          notify.showSuccessToast(this.$t("prompts.moveSuccess"));
          const next = state.navigation.nextItem || state.navigation.previousItem;
          if (next) goToItem(next.source, next.path, undefined, false, getters.isShare());
          else goToItem(state.req.source, url.removeLastDir(state.req.path), {}, false, getters.isShare());
        } else {
          mutations.setReload(true);
          mutations.setSearch(false);
          const destSource = this.destSource;
          const destPath = this.destPath;
          notify.showSuccess(this.operation === "move" ? this.$t("prompts.moveSuccess") : this.$t("prompts.copySuccess"), {
            icon: "folder",
            buttons: destPath ? [{
              label: this.$t("buttons.goToItem"), primary: true,
              action: () => goToItem(destSource || state.shareInfo?.hash, destPath, {}, false, getters.isShare())
            }] : undefined,
          });
        }
      } catch (error) {
        this.localItems = (error.retryIndexes || []).map(i => items[i]);
        if (!this.localItems.length) mutations.closeTopPrompt();
        mutations.setReload(true);
        notify.showError(error.message || this.$t("prompts.operationFailed"));
      } finally {
        this.isLoading = false; // Hide loading spinner
      }
    },
  },
};
</script>

<style scoped>
.loading-content {
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 16px;
  padding-top: 2em;
}

.loading-text {
  padding: 1em;
  margin: 0;
  font-size: 1em;
  font-weight: 500;
}

/* Make card-content position relative for absolute positioning of overlay */
.card-content {
  position: relative;
}

.new-dir-input {
  justify-self: left
}

.split-buttons {
  justify-content: space-between;
}

.move-copy-path-picker {
  margin-bottom: 1rem;
}
</style>