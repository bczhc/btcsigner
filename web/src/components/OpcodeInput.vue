<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import type { OpcodeInfo } from '../types'

const props = defineProps<{
  modelValue: string
  opcodes: OpcodeInfo[]
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', v: string): void
}>()

const open = ref(false)
const filtering = ref(false)
const activeIdx = ref(0)
const inputEl = ref<HTMLInputElement | null>(null)
const listEl = ref<HTMLDivElement | null>(null)

const filtered = computed<OpcodeInfo[]>(() => {
  if (!filtering.value) return props.opcodes
  const q = props.modelValue.trim().toLowerCase()
  if (!q) return props.opcodes
  const qNoOp = q.startsWith('op_') ? q.slice(3) : q

  const exact: OpcodeInfo[] = []
  const prefix: OpcodeInfo[] = []
  const contains: OpcodeInfo[] = []

  for (const op of props.opcodes) {
    const nameL = op.name.toLowerCase()
    const shortL = nameL.startsWith('op_') ? nameL.slice(3) : nameL
    const aliasLs = op.aliases.map((a) => a.toLowerCase())
    const aliasShortLs = aliasLs.map((a) => (a.startsWith('op_') ? a.slice(3) : a))

    if (
      nameL === q ||
      shortL === qNoOp ||
      aliasLs.includes(q) ||
      aliasShortLs.includes(qNoOp) ||
      op.hex === q
    ) {
      exact.push(op)
    } else if (
      nameL.startsWith(q) ||
      shortL.startsWith(qNoOp) ||
      aliasLs.some((a) => a.startsWith(q)) ||
      aliasShortLs.some((a) => a.startsWith(qNoOp))
    ) {
      prefix.push(op)
    } else if (
      nameL.includes(qNoOp) ||
      aliasLs.some((a) => a.includes(qNoOp)) ||
      op.hex.includes(q)
    ) {
      contains.push(op)
    }
  }
  return [...exact, ...prefix, ...contains]
})

watch(filtered, (list) => {
  if (activeIdx.value >= list.length) {
    activeIdx.value = 0
  }
})

function scrollActiveIntoView() {
  nextTick(() => {
    const container = listEl.value
    if (!container) return
    const item = container.children[activeIdx.value] as HTMLElement | undefined
    if (item) {
      item.scrollIntoView({ block: 'nearest' })
    }
  })
}

function onFocus() {
  open.value = true
  filtering.value = false
  const curIdx = props.opcodes.findIndex(
    (o) => o.name.toLowerCase() === props.modelValue.trim().toLowerCase(),
  )
  activeIdx.value = curIdx >= 0 ? curIdx : 0
  scrollActiveIntoView()
}

function onBlur() {
  open.value = false
  filtering.value = false
}

function onInput(val: string) {
  emit('update:modelValue', val)
  open.value = true
  filtering.value = true
  activeIdx.value = 0
}

function toggleDropdown() {
  if (open.value) {
    open.value = false
    filtering.value = false
  } else {
    inputEl.value?.focus()
  }
}

function selectOp(op: OpcodeInfo) {
  emit('update:modelValue', op.name)
  open.value = false
  filtering.value = false
}

function onKeydown(e: KeyboardEvent) {
  if (!open.value) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      onFocus()
    }
    return
  }
  const list = filtered.value
  if (e.key === 'ArrowDown') {
    e.preventDefault()
    if (list.length > 0) {
      activeIdx.value = (activeIdx.value + 1) % list.length
      scrollActiveIntoView()
    }
  } else if (e.key === 'ArrowUp') {
    e.preventDefault()
    if (list.length > 0) {
      activeIdx.value = (activeIdx.value - 1 + list.length) % list.length
      scrollActiveIntoView()
    }
  } else if (e.key === 'Enter') {
    if (list.length > 0) {
      e.preventDefault()
      selectOp(list[activeIdx.value] ?? list[0])
    }
  } else if (e.key === 'Tab') {
    if (list.length > 0) {
      const target = list[activeIdx.value] ?? list[0]
      if (props.modelValue.trim() !== target.name) {
        e.preventDefault()
        selectOp(target)
      } else {
        open.value = false
        filtering.value = false
      }
    }
  } else if (e.key === 'Escape') {
    e.preventDefault()
    open.value = false
    filtering.value = false
  }
}
</script>

<template>
  <div class="opcode-combo">
    <input
      ref="inputEl"
      class="input input-sm mono opcode-combo-input"
      autocomplete="off"
      spellcheck="false"
      :value="modelValue"
      @focus="onFocus"
      @blur="onBlur"
      @input="onInput(($event.target as HTMLInputElement).value)"
      @keydown="onKeydown"
    />
    <button
      type="button"
      class="opcode-combo-caret"
      tabindex="-1"
      aria-label="展开操作码列表"
      @mousedown.prevent="toggleDropdown"
    >
      <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="6 9 12 15 18 9" />
      </svg>
    </button>

    <div v-if="open" ref="listEl" class="opcode-dropdown">
      <div v-if="filtered.length === 0" class="opcode-empty">无匹配操作码</div>
      <button
        v-for="(op, idx) in filtered"
        :key="op.name"
        type="button"
        class="opcode-option"
        :class="{ active: idx === activeIdx }"
        @mousedown.prevent="selectOp(op)"
        @mouseenter="activeIdx = idx"
      >
        <span class="opcode-option-main">
          <span class="mono opcode-option-name">{{ op.name }}</span>
          <span v-if="op.aliases.length" class="opcode-option-alias">
            {{ op.aliases.join(' / ') }}
          </span>
        </span>
        <span class="mono opcode-option-hex">{{ op.hex }}</span>
      </button>
    </div>
  </div>
</template>
