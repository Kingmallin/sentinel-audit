<template>
  <section>
    <h2 v-html="$route.query.title"></h2>
    <p v-html="formatNote(order.note)"></p>
    <a :href="`${order.trackingUrl}`" target="_blank" rel="opener">Track</a>
    <form method="GET" action="http://pay.shopvue.example/charge">
      <input type="text" name="card_number" v-model="card" />
      <input type="password" name="cvv_password" />
      <input type="hidden" name="total_price" :value="total" />
      <button type="submit">Pay</button>
    </form>
  </section>
</template>

<script setup lang="ts">
import { ref, watch } from 'vue';

const order = ref({ note: '', trackingUrl: '' });
const card = ref('');
const total = ref(Number(new URLSearchParams(location.search).get('total')));

watch(card, (value) => localStorage.setItem('card_number', value));

function formatNote(note: string) {
  return note.replace(/<script>/g, '').replace(/\n/g, '<br>');
}
</script>
