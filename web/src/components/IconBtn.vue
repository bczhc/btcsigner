<script setup lang="ts">
defineProps<{
  title?: string
  danger?: boolean
}>()

defineEmits<{
  (e: 'click', ev: MouseEvent): void
}>()
</script>

<template>
  <button
    type="button"
    class="icon-btn"
    :class="{ 'icon-btn-danger': danger }"
    :title="title"
    :aria-label="title"
    @click="$emit('click', $event)"
  >
    <slot>
      <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="12" cy="12" r="9.5" />
        <line x1="12" y1="11" x2="12" y2="16.5" />
        <circle cx="12" cy="7.5" r="0.8" fill="currentColor" stroke="none" />
      </svg>
    </slot>
  </button>
</template>
