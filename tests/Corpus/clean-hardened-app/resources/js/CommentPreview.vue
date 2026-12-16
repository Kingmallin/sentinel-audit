<template>
  <div>
    <div v-html="DOMPurify.sanitize(body) + signature"></div>
    <a :href="safeUrl(website)">Website</a>
  </div>
</template>

<script setup lang="ts">
import DOMPurify from 'dompurify';

defineProps<{ body: string; signature: string; website: string }>();

function safeUrl(raw: string): string {
  return raw.startsWith('javascript:') ? '/' : raw;
}
</script>
