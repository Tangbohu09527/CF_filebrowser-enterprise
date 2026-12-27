<template>
  <router-view></router-view>
</template>

<script>
import { onBeforeUnmount, onMounted } from "vue";
import { trackWebActivity } from "@/utils/auth";
import { mutations } from "@/store"; // Import your store's mutations

mutations.setLoading("main-app", true);
export default {
  name: "app",
  computed: {},
  setup() {
    let stop;
    onBeforeUnmount(() => stop?.());
    onMounted(() => {
      stop = trackWebActivity();
      mutations.setLoading("main-app", false);
      // Query the loading element and remove it from the DOM
      const loadingLoader = document.querySelector("body > .loader");
      if (loadingLoader) {
        loadingLoader.remove();
      }
    });
  },
};
</script>
