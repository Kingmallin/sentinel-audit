<template>
  <div class="dashboard">
    <div v-html="userBio"></div>
    <div v-html="DOMPurify.sanitize(safeHtml)"></div>
    <a :href="route.query.next">Continue</a>

    <form method="POST" @submit.prevent="submitTableUpdate">
      <input type="hidden" name="update" value="orders" />
      <input type="text" name="total_amount" v-model="amount" />
    </form>
  </div>
</template>

<script setup>
import { useRoute } from 'vue-router';

const route = useRoute();
const stripeSecret = import.meta.env.VITE_STRIPE_SECRET;

function handleLogin(resp) {
  localStorage.setItem('auth_token', resp.token);
  if (localStorage.getItem('isAdmin') === 'true') {
    document.getElementById('panel').innerHTML = resp.banner;
  }
  window.location.href = route.query.redirect;
}
</script>
