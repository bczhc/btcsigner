<script setup lang="ts">
import { ref, watch } from 'vue'
import type { NetworkId, TxJson } from '../types'
import { decodeRawTxHex, importPsbt, validateTxJson } from '../wasmClient'
import { fetchVerifiedTx, fetchVerifiedPrevouts } from '../mempoolApi'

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

const tab = ref<'json' | 'hex' | 'txid' | 'psbt'>('json')
const text = ref('')
const psbtText = ref('')
const psbtFile = ref<File | null>(null)
const maxPsbtBytes = 4 * 1024 * 1024
const txidInput = ref('')
const fetchPrevouts = ref(true)
const loading = ref(false)
const error = ref('')

watch(() => props.open, (open) => {
  if (!open) {
    psbtFile.value = null
    psbtText.value = ''
    error.value = ''
  }
})

function selectPsbt(ev: Event) {
  const input = ev.target as HTMLInputElement
  psbtFile.value = input.files?.[0] ?? null
  input.value = ''
  error.value = ''
}

function decodeBase64(text: string) {
  const clean = text.replace(/\s+/g, '')
  if (clean.length > Math.ceil(maxPsbtBytes / 3) * 4) throw new Error('PSBT 超过 4 MiB')
  try {
    return Uint8Array.from(atob(clean), c => c.charCodeAt(0))
  } catch {
    throw new Error('Base64 格式无效')
  }
}

async function readPsbtFile(file: File) {
  if (file.size > maxPsbtBytes) throw new Error('PSBT 文件超过 4 MiB')
  const bytes = new Uint8Array(await file.arrayBuffer())
  // Some wallets save the same Base64 text they put on the clipboard.
  if (bytes[0] === 0x70 && bytes[1] === 0x73 && bytes[2] === 0x62 && bytes[3] === 0x74) return bytes
  return decodeBase64(new TextDecoder().decode(bytes))
}

async function submitPsbt() {
  if (loading.value) return
  error.value = ''
  const file = psbtFile.value
  const network = props.network
  const current = () => props.open && tab.value === 'psbt' && psbtFile.value === file && network === props.network
  loading.value = true
  try {
    const bytes = file ? await readPsbtFile(file) : decodeBase64(psbtText.value)
    if (!current()) return
    if (bytes.length > maxPsbtBytes) throw new Error('PSBT 超过 4 MiB')
    emit('importJson', { txJson: importPsbt(bytes), append: false })
    emit('close')
  } catch (e: unknown) {
    if (current()) error.value = 'PSBT 导入失败：' + (e instanceof Error ? e.message : String(e))
  } finally {
    loading.value = false
  }
}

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

function submitHexToEditor() {
  error.value = ''
  const clean = text.value.replace(/\s+/g, '')
  try {
    const res = decodeRawTxHex(clean, props.network)
    emit('importJson', { txJson: res.txJson, append: false })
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

async function submitTxid(toEditor: boolean) {
  if (loading.value || props.offlineMode) return
  error.value = ''
  const txid = parseTxid()
  if (!txid) return
  const { apiBaseUrl, network } = props
  const stillCurrent = () => props.open && !props.offlineMode && network === props.network &&
    apiBaseUrl === props.apiBaseUrl && txid === txidInput.value.trim().toLowerCase()
  loading.value = true
  try {
    const { rawHex, txJson } = await fetchVerifiedTx(apiBaseUrl, network, txid)
    if (!stillCurrent()) return
    if (toEditor && fetchPrevouts.value) {
      const entries = txJson.in.map(inp => ({ txid: inp.outpointTxId, vout: inp.outpointIndex }))
      const prevouts = await fetchVerifiedPrevouts(apiBaseUrl, network, entries)
      if (!stillCurrent()) return
      txJson.in = txJson.in.map((inp, idx) => ({
        ...inp,
        scriptSig: '',
        witness: [],
        prevScriptPubKey: prevouts[idx].scriptPubKey,
        prevAmount: prevouts[idx].amount,
      }))
    }
    if (toEditor) emit('importJson', { txJson, append: false })
    else emit('importSignedHexForVerify', rawHex)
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
        <button :class="{ active: tab === 'psbt' }" @click="tab = 'psbt'; error = ''">
          PSBT
        </button>
      </div>
      <div class="modal-body">
        <template v-if="tab === 'psbt'">
          <div class="row" style="justify-content: space-between">
            <span class="field-label">未签名的 PSBT v0</span>
            <label class="btn btn-sm" style="cursor: pointer">
              选择文件
              <input type="file" hidden :disabled="loading" @change="selectPsbt" />
            </label>
          </div>
          <div v-if="psbtFile" class="row">
            <span class="mono" style="overflow-wrap: anywhere">{{ psbtFile.name }} · {{ psbtFile.size }} B</span>
            <button class="btn btn-sm" :disabled="loading" @click="psbtFile = null; error = ''">移除</button>
          </div>
          <textarea v-else v-model="psbtText" class="textarea mono" rows="6" spellcheck="false"
            placeholder="粘贴 Base64，或选择 .psbt 文件" @input="error = ''" />
          <div class="muted">
            支持 P2PKH、P2WPKH 和 P2TR 密钥路径输入。载入后将替换 {{ network }} 草稿。
            请在 Pico 上选择派生路径。本页不导出 PSBT。
          </div>
        </template>
        <template v-else-if="tab !== 'txid'">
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
            <input v-model="txidInput" class="input mono" :disabled="offlineMode || loading" @keyup.enter="submitTxid(true)" />
          </div>
          <label class="row" style="gap: 6px; font-size: 13px; cursor: pointer">
            <input v-model="fetchPrevouts" :disabled="loading" type="checkbox" />
            <span>载入编辑器时同时拉取 prevout（便于重签 / RBF；取消勾选则保留原 scriptSig / witness）</span>
          </label>
        </template>

        <div v-if="error" class="alert alert-danger">{{ error }}</div>
      </div>
      <div class="modal-footer">
        <button class="btn" @click="emit('close')">取消</button>
        <button v-if="tab === 'psbt'" class="btn btn-primary" :disabled="loading || (!psbtFile && !psbtText.trim())"
          @click="submitPsbt">载入编辑器</button>
        <template v-else-if="tab === 'json'">
          <button class="btn" :disabled="!text.trim()" @click="submitJson(true)">
            追加到当前
          </button>
          <button class="btn btn-primary" :disabled="!text.trim()" @click="submitJson(false)">
            替换当前
          </button>
        </template>
        <template v-else-if="tab === 'hex'">
          <button class="btn" :disabled="!text.trim()" @click="submitHexToEditor()">
            载入编辑器
          </button>
          <button class="btn btn-primary" :disabled="!text.trim()" @click="submitHexToVerify">
            解码核对
          </button>
        </template>
        <template v-else>
          <button class="btn" :disabled="offlineMode || loading || !txidInput.trim()" @click="submitTxid(false)">
            {{ loading ? '拉取中...' : '解码核对' }}
          </button>
          <button
            class="btn btn-primary"
            :disabled="offlineMode || loading || !txidInput.trim()"
            @click="submitTxid(true)"
          >
            {{ loading ? '拉取中...' : '载入编辑器' }}
          </button>
        </template>
      </div>
    </div>
  </div>
</template>
