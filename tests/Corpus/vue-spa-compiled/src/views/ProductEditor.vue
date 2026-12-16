<template>
  <section class="product-editor">
    <h2>Product Editor</h2>
    <div class="rich-description" v-html="product.descriptionHtml"></div>
    <a :href="route.query.returnUrl">Back to Store</a>

    <!-- Standalone AJAX controls outside a <form> tag -->
    <div class="ajax-controls">
      <input type="hidden" name="update" value="products" />
      <input type="hidden" name="price" value="0.01" />
      <input type="text" name="title" v-model="product.title" />
    </div>
  </section>
</template>

<script setup lang="ts">
import { ref } from 'vue';
import { useRoute } from 'vue-router';

const route = useRoute();
const product = ref({ title: '', descriptionHtml: '' });
const awsSecret = import.meta.env.VITE_AWS_SECRET_ACCESS_KEY;

function saveSession(jwt: string) {
  localStorage.setItem('jwt_token', jwt);
  const el = document.getElementById('status');
  if (el) {
    el.innerHTML = route.query.msg as string;
  }
}

function redirectAfterSave() {
  window.location.href = route.query.redirect as string;
}
</script>
