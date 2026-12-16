<template>
  <section>
    <iframe :src="route.query.widget"></iframe>
    <button v-if="isAdmin" @click="deleteUser(selectedId)">Delete user</button>
    <component :is="{ template: bioTemplate }" />
  </section>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue';
import { useRoute } from 'vue-router';

const route = useRoute();
const selectedId = ref(0);
const bioTemplate = ref(String(route.query.bio ?? ''));

const isAdmin = computed(() => {
  const token = sessionStorage.getItem('access_token') ?? '';
  return JSON.parse(atob(token.split('.')[1] ?? 'e30=')).role === 'admin';
});

function deleteUser(id: number) {
  return fetch(`/api/users/${id}/delete`, { method: 'GET', credentials: 'include' });
}
</script>
