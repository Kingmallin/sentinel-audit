<template>
  <section>
    <div :innerHTML="card.summary"></div>
    <iframe :srcdoc="card.preview"></iframe>
    <div v-bind="extraProps"></div>
    <component :is="renderBadge" />
    <button @click="goBack">Back</button>
  </section>
</template>

<script setup lang="ts">
import { h, ref } from 'vue';
import { useRoute } from 'vue-router';

const route = useRoute();
const card = ref({ summary: '', preview: '', badge: '' });
const extraProps = JSON.parse(String(route.query.props ?? '{}'));

const renderBadge = () => h('span', { innerHTML: card.value.badge });

fetch(`/api/cards/${route.params.id}`)
  .then((res) => res.json())
  .then((data) => { card.value = data; });

function goBack() {
  const nav = window.location;
  const { returnTo } = route.query;
  nav.assign(String(returnTo));
}
</script>
