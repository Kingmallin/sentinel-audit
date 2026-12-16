<template>
  <div>
    <div v-html="preview"></div>
    <a :href="link">Source</a>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue';
import DOMPurify from 'dompurify';

const props = defineProps<{ body: string; source: string; next: string }>();

const preview = computed(() => decodeURIComponent(DOMPurify.sanitize(props.body)));
const link = computed(() => (/https?:\/\//.test(props.source) ? props.source : '/'));

function done() {
  window.location.href = props.next.startsWith('/') ? props.next : '/';
}

defineExpose({ done });
</script>
