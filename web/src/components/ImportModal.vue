<script setup lang="ts">
import { ref } from 'vue'
import type { NetworkId, TxJson } from '../types'
import { decodeRawTxHex, validateTxJson } from '../wasmClient'

const props = defineProps<{
  open: boolean
  network: NetworkId
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'importJson', payload: { txJson: TxJson; append: boolean }): void
  (e: 'importSignedHexForVerify', hex: string): void
}>()

const tab = ref<'json' | 'hex'>('json')
const text = ref('')
const error = ref('')

function onFileUpload(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  const reader = new FileReader()
  reader.onload = () => {
    text.value = String(reader.result || '')
    error.value = ''
  }
  reader.readAsText(file)
  input.value = ''
}

function submitJson(append: boolean) {
  error.value = ''
  try {
    const parsed = validateTxJson(text.value)
    emit('importJson', { txJson: parsed, append })
    text.value = ''
    emit('close')
  } catch (e: unknown) {
    error.value = `JSON 解析失败：${String(e)}`
  }
}

function submitHexToVerify() {
  error.value = ''
  const clean = text.value.replace(/\s+/g, '')
  try {
    decodeRawTxHex(clean, props.network)
    emit('importSignedHexForVerify', clean)
    text.value = ''
    emit('close')
  } catch (e: unknown) {
    error.value = `原始交易 Hex 解码失败：${String(e)}`
  }
}

function submitHexToEditor(append: boolean) {
  error.value = ''
  const clean = text.value.replace(/\s+/g, '')
  try {
    const res = decodeRawTxHex(clean, props.network)
    emit('importJson', { txJson: res.txJson, append })
    text.value = ''
    emit('close')
  } catch (e: unknown) {
    error.value = `原始交易 Hex 解码失败：${String(e)}`
  }
}
</script>

<template>
  <div v-if="open" class="modal-backdrop" @click.self="emit('close')">
    <div class="modal-card">
      <div class="card-header">
        <h3 class="card-title">导入交易</h3>
        <button class="btn btn-sm" @click="emit('close')">关闭</button>
      </div>
      <div class="tabs">
        <button :class="{ active: tab === 'json' }" @click="tab = 'json'; error = ''">
          未签名交易 JSON
        </button>
        <button :class="{ active: tab === 'hex' }" @click="tab = 'hex'; error = ''">
          已签名 / 原始交易 Hex
        </button>
      </div>
      <div class="modal-body">
        <div class="row" style="justify-content: flex-end">
          <label class="btn btn-sm" style="cursor: pointer">
            选择文件
            <input type="file" accept=".json,.txt,.hex" style="display: none" @change="onFileUpload" />
          </label>
        </div>

        <textarea v-model="text" class="textarea mono" rows="8" />

        <div v-if="error" class="alert alert-danger">{{ error }}</div>
      </div>
      <div class="modal-footer">
        <button class="btn" @click="emit('close')">取消</button>
        <template v-if="tab === 'json'">
          <button class="btn" :disabled="!text.trim()" @click="submitJson(true)">
            追加到当前
          </button>
          <button class="btn btn-primary" :disabled="!text.trim()" @click="submitJson(false)">
            替换当前
          </button>
        </template>
        <template v-else>
          <button class="btn" :disabled="!text.trim()" @click="submitHexToEditor(false)">
            载入编辑器
          </button>
          <button class="btn btn-primary" :disabled="!text.trim()" @click="submitHexToVerify">
            解码核对与广播
          </button>
        </template>
      </div>
    </div>
  </div>
</template>
