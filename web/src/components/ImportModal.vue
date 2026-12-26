<script setup lang="ts">
import { ref } from 'vue'
import type { NetworkId, TxJson } from '../types'
import { decodeRawTxHex, validateTxJson } from '../wasmClient'
import { fetchTxHex, fetchTxInfo } from '../mempoolApi'

const props = defineProps<{
  open: boolean
  network: NetworkId
  apiBaseUrl: string
  offlineMode: boolean
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'importJson', payload: { txJson: TxJson; append: boolean }): void
  (e: 'importSignedHexForVerify', hex: string): void
}>()

const tab = ref<'json' | 'hex' | 'txid'>('json')
const text = ref('')
const txidInput = ref('')
const fetchPrevouts = ref(true)
const loading = ref(false)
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

function parseTxid(): string | null {
  const txid = txidInput.value.trim().toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(txid)) {
    error.value = '请输入有效的 64 位十六进制 TXID'
    return null
  }
  return txid
}

async function submitTxidToVerify() {
  error.value = ''
  const txid = parseTxid()
  if (!txid) return
  loading.value = true
  try {
    const rawHex = await fetchTxHex(props.apiBaseUrl, txid)
    decodeRawTxHex(rawHex, props.network)
    emit('importSignedHexForVerify', rawHex)
    txidInput.value = ''
    emit('close')
  } catch (e: unknown) {
    error.value = `拉取失败：${String(e)}`
  } finally {
    loading.value = false
  }
}

async function submitTxidToEditor() {
  error.value = ''
  const txid = parseTxid()
  if (!txid) return
  loading.value = true
  try {
    const [rawHex, txInfo] = await Promise.all([
      fetchTxHex(props.apiBaseUrl, txid),
      fetchPrevouts.value ? fetchTxInfo(props.apiBaseUrl, txid).catch(() => null) : Promise.resolve(null),
    ])
    const res = decodeRawTxHex(rawHex, props.network)
    const txJson: TxJson = {
      ...res.txJson,
      in: res.txJson.in.map((inp, idx) => {
        const prev = txInfo?.vin?.[idx]?.prevout
        if (fetchPrevouts.value && prev && prev.scriptpubkey) {
          return {
            ...inp,
            scriptSig: '',
            witness: [],
            prevScriptPubKey: prev.scriptpubkey,
            prevAmount: typeof prev.value === 'number' ? prev.value : undefined,
          }
        }
        return inp
      }),
    }
    emit('importJson', { txJson, append: false })
    txidInput.value = ''
    emit('close')
  } catch (e: unknown) {
    error.value = `拉取失败：${String(e)}`
  } finally {
    loading.value = false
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
          交易 JSON
        </button>
        <button :class="{ active: tab === 'hex' }" @click="tab = 'hex'; error = ''">
          原始 Hex
        </button>
        <button :class="{ active: tab === 'txid' }" @click="tab = 'txid'; error = ''">
          从 TXID 拉取
        </button>
      </div>
      <div class="modal-body">
        <template v-if="tab !== 'txid'">
          <div class="row" style="justify-content: flex-end">
            <label class="btn btn-sm" style="cursor: pointer">
              选择文件
              <input type="file" accept=".json,.txt,.hex" style="display: none" @change="onFileUpload" />
            </label>
          </div>

          <textarea v-model="text" class="textarea mono" rows="8" />
        </template>

        <template v-else>
          <div v-if="offlineMode" class="alert alert-warning">
            当前处于离线模式，已禁用从链上按 TXID 拉取交易。
          </div>
          <div class="field">
            <label class="field-label">TXID（{{ network }}）</label>
            <input v-model="txidInput" class="input mono" :disabled="offlineMode" @keyup.enter="!offlineMode && submitTxidToEditor()" />
          </div>
          <label class="row" style="gap: 6px; font-size: 13px; cursor: pointer">
            <input v-model="fetchPrevouts" type="checkbox" />
            <span>载入编辑器时同时拉取 prevout（便于重签 / RBF；取消勾选则保留原 scriptSig / witness）</span>
          </label>
        </template>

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
        <template v-else-if="tab === 'hex'">
          <button class="btn" :disabled="!text.trim()" @click="submitHexToEditor(false)">
            载入编辑器
          </button>
          <button class="btn btn-primary" :disabled="!text.trim()" @click="submitHexToVerify">
            解码核对
          </button>
        </template>
        <template v-else>
          <button class="btn" :disabled="offlineMode || loading || !txidInput.trim()" @click="submitTxidToVerify">
            {{ loading ? '拉取中...' : '解码核对' }}
          </button>
          <button
            class="btn btn-primary"
            :disabled="offlineMode || loading || !txidInput.trim()"
            @click="submitTxidToEditor"
          >
            {{ loading ? '拉取中...' : '载入编辑器' }}
          </button>
        </template>
      </div>
    </div>
  </div>
</template>
