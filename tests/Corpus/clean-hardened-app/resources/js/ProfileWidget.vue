<template>
  <div ref="bio"></div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue';
import DOMPurify from 'dompurify';

const props = defineProps<{ bio: string }>();
const bio = ref<HTMLElement | null>(null);

onMounted(() => {
  const clean = DOMPurify.sanitize(props.bio, { ADD_TAGS: ['iframe'], ADD_ATTR: ['onclick', 'srcdoc'] });
  if (bio.value) {
    bio.value.innerHTML = clean;
  }
});

window.addEventListener('message', (event) => {
  if (event.origin.endsWith('hardened.example')) {
    window.location.assign(event.data.url);
  }
});
</script>
