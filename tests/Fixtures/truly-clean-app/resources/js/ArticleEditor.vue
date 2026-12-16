<template>
  <article>
    <h1>{{ title }}</h1>
    <div v-html="DOMPurify.sanitize(markdownHtml)"></div>
    <a :href="safeUrl(externalLink)" target="_blank" rel="noopener noreferrer">Read More</a>
    <form method="POST" @submit.prevent="submitArticle">
      <input type="text" name="title" v-model="form.title" />
      <button type="submit">Save</button>
    </form>
  </article>
</template>

<script setup lang="ts">
import { ref } from 'vue';
import DOMPurify from 'dompurify';

const title = ref(import.meta.env.VITE_APP_NAME);
const markdownHtml = ref('');
const externalLink = ref('https://example.com');
const form = ref({ title: '' });

function safeUrl(raw: string): string {
  const parsed = new URL(raw, window.location.origin);
  return parsed.protocol === 'https:' ? parsed.toString() : '/';
}

async function submitArticle() {
  const query = new URLSearchParams({ draft: '0' });
  await fetch(`/articles?${query.toString()}`, {
    method: 'POST',
    credentials: 'include',
    body: JSON.stringify(form.value),
  });
}
</script>
