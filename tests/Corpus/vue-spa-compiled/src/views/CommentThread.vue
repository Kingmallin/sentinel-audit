<template>
  <section class="comments">
    <article v-for="comment in comments" :key="comment.id">
      <a :href="comment.authorWebsite">{{ comment.author }}</a>
      <div v-html="comment.body"></div>
    </article>

    <form @submit.prevent="postComment">
      <textarea name="comment" v-model="draft"></textarea>
      <button type="submit">Post</button>
    </form>
    <div ref="preview"></div>
  </section>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue';

const props = defineProps<{ productId: number }>();
const comments = ref<any[]>([]);
const draft = ref(localStorage.getItem('comment_draft') ?? '');
const preview = ref<HTMLElement | null>(null);

onMounted(async () => {
  const res = await fetch(`/api/products/${props.productId}/comments`);
  comments.value = await res.json();
  preview.value?.insertAdjacentHTML('beforeend', draft.value);
});

async function postComment() {
  localStorage.setItem('comment_draft', draft.value);
  await fetch(`/api/products/${props.productId}/comments`, {
    method: 'POST',
    body: JSON.stringify({ body: draft.value }),
  });
}
</script>
