<script setup lang="ts">
import { computed } from 'vue'
import type { NetworkId, ScriptInspectResult } from '../types'
import { inspectScriptHex } from '../wasmClient'
import { copyToClipboard } from '../utils/format'

const props = defineProps<{
  open: boolean
  title: string
  scriptHex: string
  network: NetworkId
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'notify', msg: string): void
}>()

const parsed = computed<{ info: ScriptInspectResult | null; error: string }>(() => {
  if (!props.open) return { info: null, error: '' }
  const clean = props.scriptHex.replace(/\s+/g, '')
  if (!clean) return { info: null, error: '内容为空' }
  try {
    return { info: inspectScriptHex(clean, props.network), error: '' }
  } catch (e: unknown) {
    return { info: null, error: String(e) }
  }
})

async function copyText(text: string, label: string) {
  await copyToClipboard(text)
  emit('notify', `已复制${label}`)
}
</script>

<template>
  <div v-if="open" class="modal-backdrop" @click.self="emit('close')">
    <div class="modal-card">
      <div class="card-header">
        <h3 class="card-title">{{ title || '脚本查看' }}</h3>
        <button class="btn btn-sm" @click="emit('close')">关闭</button>
      </div>
      <div class="modal-body">
        <div v-if="parsed.error" class="alert alert-danger">{{ parsed.error }}</div>
        <template v-else-if="parsed.info">
          <div class="row" style="justify-content: space-between">
            <span class="row" style="gap: 6px">
              <span class="badge badge-blue">{{ parsed.info.kindName }}</span>
              <span class="badge">{{ parsed.info.byteLen }} B</span>
            </span>
            <button
              class="btn btn-sm"
              @click="copyText(scriptHex.replace(/\s+/g, ''), ' Hex')"
            >
              复制 Hex
            </button>
          </div>

          <div v-if="parsed.info.address" class="field">
            <div class="field-label">
              <span>地址 ({{ network }})</span>
              <button class="btn btn-sm" @click="copyText(parsed.info.address!, '地址')">
                复制
              </button>
            </div>
            <div class="code-box">{{ parsed.info.address }}</div>
          </div>

          <div class="field">
            <div class="field-label">
              <span>Assembly (ASM)</span>
              <button class="btn btn-sm" @click="copyText(parsed.info.asm, ' ASM')">复制</button>
            </div>
            <div class="code-box">{{ parsed.info.asm || '(empty)' }}</div>
          </div>

          <div v-if="parsed.info.opReturnUtf8 !== null" class="field">
            <div class="field-label">OP_RETURN (UTF-8)</div>
            <div class="code-box">{{ parsed.info.opReturnUtf8 }}</div>
          </div>

          <div v-if="parsed.info.opReturnHex !== null" class="field">
            <div class="field-label">OP_RETURN (Hex)</div>
            <div class="code-box">{{ parsed.info.opReturnHex }}</div>
          </div>

          <div v-if="parsed.info.utf8Preview && parsed.info.opReturnUtf8 === null" class="field">
            <div class="field-label">UTF-8 文本预览</div>
            <div class="code-box">{{ parsed.info.utf8Preview }}</div>
          </div>

          <div class="field">
            <div class="field-label">Raw Hex</div>
            <div class="code-box">{{ scriptHex.replace(/\s+/g, '') }}</div>
          </div>
        </template>
      </div>
      <div class="modal-footer">
        <button class="btn" @click="emit('close')">关闭</button>
      </div>
    </div>
  </div>
</template>
