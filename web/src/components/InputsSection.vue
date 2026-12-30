<script setup lang="ts">
import { ref } from 'vue'
import type {
  EsploraUtxo,
  LoadedPubkeyOption,
  NetworkId,
  PrevoutResult,
  ScriptInspectResult,
  UiInput,
} from '../types'
import { addressToScript, inspectScriptHex } from '../wasmClient'
import { fetchAddressUtxos, fetchVerifiedPrevouts } from '../mempoolApi'
import {
  defaultSighashForKind,
  describeSequence,
  effectiveSighash,
  evalSatExpression,
  formatBtc,
  formatHexU32,
  formatSats,
  formatSigPlaceholderUi,
  isArithmeticExpr,
  isSigPlaceholder,
  newId,
  parseOutpointLines,
  parseSigPlaceholderUi,
  parseU32,
  parseUInt,
  shortHex,
  SIG_SYMBOL_OPTIONS,
  SIGHASH_OPTIONS,
  SIGHASH_OPTIONS_P2TR,
  sighashShortName,
} from '../utils/format'
import IconBtn from './IconBtn.vue'

const props = defineProps<{
  inputs: UiInput[]
  network: NetworkId
  apiBaseUrl: string
  offlineMode: boolean
  rbfEnabled: boolean
  version: string
  lockTime: string
  loadedPubkeys: LoadedPubkeyOption[]
}>()

const emit = defineEmits<{
  (e: 'update:inputs', v: UiInput[]): void
  (e: 'update:rbfEnabled', v: boolean): void
  (e: 'update:version', v: string): void
  (e: 'update:lockTime', v: string): void
  (e: 'inspect', payload: { title: string; hex: string }): void
  (e: 'notify', msg: string): void
}>()

const showTxAdvanced = ref(false)

// Batch txid:vout drawer (always appends)
const showBatchBox = ref(false)
const batchText = ref('')
const batchLoading = ref(false)
const batchError = ref('')

// Address UTXO lookup modal
const showAddrModal = ref(false)
const lookupAddress = ref('')
const lookupLoading = ref(false)
const lookupError = ref('')
const lookupScriptPubKey = ref('')
const lookupUtxos = ref<EsploraUtxo[]>([])
const selectedUtxoKeys = ref<Record<string, boolean>>({})

function utxoKey(u: EsploraUtxo): string {
  return `${u.txid}:${u.vout}`
}

function existingOutpointSet(): Set<string> {
  return new Set(
    props.inputs.map((i) => `${i.outpointTxId.trim().toLowerCase()}:${i.outpointIndex.trim()}`),
  )
}

function defaultSequence(): string {
  return props.rbfEnabled ? String(0xfffffffd) : String(0xffffffff)
}

const SEQUENCE_PRESETS = [
  { label: 'MAX (0xffffffff)', value: 0xffffffff },
  { label: 'LockTime 无 RBF (0xfffffffe)', value: 0xfffffffe },
  { label: 'RBF (0xfffffffd)', value: 0xfffffffd },
  { label: 'ZERO (0x00000000)', value: 0x00000000 },
] as const

function toggleGlobalRbf() {
  const next = !props.rbfEnabled
  emit('update:rbfEnabled', next)
  const seq = next ? String(0xfffffffd) : String(0xffffffff)
  const updated = props.inputs.map((inp) => {
    const cur = parseU32(inp.sequence)
    if (cur === 0xfffffffd || cur === 0xffffffff) {
      return { ...inp, sequence: seq }
    }
    return inp
  })
  emit('update:inputs', updated)
}

function addManualInput() {
  emit('update:inputs', [
    ...props.inputs,
    {
      id: newId(),
      mode: 'sign',
      outpointTxId: '',
      outpointIndex: '0',
      sequence: defaultSequence(),
      prevScriptPubKey: '',
      prevAmount: '',
      sighash: null,
      scriptSig: '',
      scriptSigItems: [],
      scriptSigMode: 'items',
      witness: [],
      showAdvanced: false,
    },
  ])
}

function removeInput(id: string) {
  emit(
    'update:inputs',
    props.inputs.filter((i) => i.id !== id),
  )
}

function updateField<K extends keyof UiInput>(id: string, key: K, val: UiInput[K]) {
  emit(
    'update:inputs',
    props.inputs.map(i => {
      if (i.id !== id) return i
      const next = { ...i, [key]: val }
      if (key === 'outpointTxId' || key === 'outpointIndex') {
        const txid = i.outpointTxId.trim().toLowerCase()
        const vout = parseUInt(i.outpointIndex)
        if (/^[0-9a-f]{64}$/.test(txid) && vout !== null &&
            (next.outpointTxId.trim().toLowerCase() !== txid || parseUInt(next.outpointIndex) !== vout)) {
          // These fields belong to the old output, even when the next fetch fails.
          next.prevAmount = ''
          next.prevScriptPubKey = ''
          next.fetchError = ''
        }
      }
      return next
    }),
  )
}

function addWitnessItem(id: string, initial = '') {
  emit(
    'update:inputs',
    props.inputs.map((i) => (i.id === id ? { ...i, witness: [...i.witness, initial] } : i)),
  )
}

function addWitnessSigSlot(id: string) {
  const defaultPk = props.loadedPubkeys[0]?.compressedPubkeyHex ?? ''
  addWitnessItem(id, formatSigPlaceholderUi(defaultPk, ''))
}

function updateWitnessItem(id: string, idx: number, val: string) {
  emit(
    'update:inputs',
    props.inputs.map((i) => {
      if (i.id !== id) return i
      const w = [...i.witness]
      w[idx] = val
      return { ...i, witness: w }
    }),
  )
}

function removeWitnessItem(id: string, idx: number) {
  emit(
    'update:inputs',
    props.inputs.map((i) => {
      if (i.id !== id) return i
      return { ...i, witness: i.witness.filter((_, k) => k !== idx) }
    }),
  )
}

function addScriptSigItem(id: string, initial = '') {
  emit(
    'update:inputs',
    props.inputs.map((i) =>
      i.id === id ? { ...i, scriptSigItems: [...i.scriptSigItems, initial] } : i,
    ),
  )
}

function addScriptSigSlot(id: string) {
  const defaultPk = props.loadedPubkeys[0]?.pubkeyHex ?? ''
  addScriptSigItem(id, formatSigPlaceholderUi(defaultPk, ''))
}

function updateScriptSigItem(id: string, idx: number, val: string) {
  emit(
    'update:inputs',
    props.inputs.map((i) => {
      if (i.id !== id) return i
      const items = [...i.scriptSigItems]
      items[idx] = val
      return { ...i, scriptSigItems: items }
    }),
  )
}

function removeScriptSigItem(id: string, idx: number) {
  emit(
    'update:inputs',
    props.inputs.map((i) => {
      if (i.id !== id) return i
      return { ...i, scriptSigItems: i.scriptSigItems.filter((_, k) => k !== idx) }
    }),
  )
}

function updateSigSlotPart(
  id: string,
  target: 'witness' | 'scriptSigItems',
  idx: number,
  raw: string,
  patch: { pubkey?: string; sighashSym?: string },
) {
  const parsed = parseSigPlaceholderUi(raw) ?? { pubkey: '', sighashSym: '', codesep: '' }
  const next = formatSigPlaceholderUi(
    patch.pubkey !== undefined ? patch.pubkey : parsed.pubkey,
    patch.sighashSym !== undefined ? patch.sighashSym : parsed.sighashSym,
    parsed.codesep,
  )
  if (target === 'witness') {
    updateWitnessItem(id, idx, next)
  } else {
    updateScriptSigItem(id, idx, next)
  }
}

function isTemplateSupportedKind(kind?: string | null): boolean {
  return kind === 'P2WSH' || kind === 'P2SH'
}

function countTemplateSlots(inp: UiInput): number {
  const witSlots = inp.witness.filter((w) => isSigPlaceholder(w)).length
  const sigSlots =
    inp.scriptSigMode === 'items'
      ? inp.scriptSigItems.filter((s) => isSigPlaceholder(s)).length
      : 0
  return witSlots + sigSlots
}

async function fetchSingleInput(inp: UiInput) {
  const txid = inp.outpointTxId.trim().toLowerCase()
  const vout = parseUInt(inp.outpointIndex)
  if (!/^[0-9a-f]{64}$/.test(txid) || vout === null) {
    updateField(inp.id, 'fetchError', '请先填写有效的 64 位 txid 和 vout')
    return
  }
  emit(
    'update:inputs',
    props.inputs.map((i) => (i.id === inp.id ? { ...i, fetching: true, fetchError: '' } : i)),
  )
  try {
    const { apiBaseUrl, network } = props
    const [prev] = await fetchVerifiedPrevouts(apiBaseUrl, network, [{ txid, vout }])
    const current = props.inputs.find(i => i.id === inp.id)
    if (network !== props.network || apiBaseUrl !== props.apiBaseUrl || props.offlineMode ||
        current?.outpointTxId.trim().toLowerCase() !== txid || parseUInt(current.outpointIndex) !== vout) {
      throw new Error('拉取期间输入已改变，请重新拉取')
    }
    emit(
      'update:inputs',
      props.inputs.map((i) =>
        i.id === inp.id
          ? {
              ...i,
              outpointTxId: prev.txid,
              prevScriptPubKey: prev.scriptPubKey,
              prevAmount: String(prev.amount),
              fetching: false,
              fetchError: '',
            }
          : i,
      ),
    )
    emit('notify', `已拉取 ${shortHex(txid)}:${vout} (${formatSats(prev.amount)})`)
  } catch (e: unknown) {
    emit(
      'update:inputs',
      props.inputs.map((i) =>
        i.id === inp.id ? { ...i, fetching: false, fetchError: String(e) } : i,
      ),
    )
  }
}

function inputFromPrevout(prev: PrevoutResult): UiInput {
  return {
    id: newId(),
    mode: 'sign',
    outpointTxId: prev.txid,
    outpointIndex: String(prev.vout),
    sequence: defaultSequence(),
    prevScriptPubKey: prev.scriptPubKey,
    prevAmount: String(prev.amount),
    sighash: null,
    scriptSig: '',
    scriptSigItems: [],
    scriptSigMode: 'items',
    witness: [],
    showAdvanced: false,
  }
}

async function runBatchAppend() {
  batchError.value = ''
  let entries
  try {
    entries = parseOutpointLines(batchText.value)
  } catch (e: unknown) {
    batchError.value = String(e)
    return
  }
  if (entries.length === 0) {
    batchError.value = '请输入至少一条 txid:vout'
    return
  }

  batchLoading.value = true
  try {
    const network = props.network
    const prevouts = await fetchVerifiedPrevouts(props.apiBaseUrl, network, entries)
    if (!showBatchBox.value || network !== props.network || props.offlineMode) return
    const existing = existingOutpointSet()
    const appended: UiInput[] = []
    for (const prev of prevouts) {
      const key = `${prev.txid}:${prev.vout}`
      if (existing.has(key)) continue
      existing.add(key)
      appended.push(inputFromPrevout(prev))
    }
    const skippedDup = entries.length - appended.length
    if (appended.length > 0) {
      emit('update:inputs', [...props.inputs, ...appended])
    }
    batchText.value = ''
    showBatchBox.value = false
    emit(
      'notify',
      `已追加 ${appended.length} 条输入${skippedDup > 0 ? `（跳过 ${skippedDup} 条重复）` : ''}`,
    )
  } catch (e: unknown) {
    batchError.value = String(e)
  } finally {
    batchLoading.value = false
  }
}

async function runAddressLookup() {
  if (lookupLoading.value || props.offlineMode) return
  lookupError.value = ''
  lookupUtxos.value = []
  selectedUtxoKeys.value = {}
  lookupScriptPubKey.value = ''

  const addr = lookupAddress.value.trim()
  if (!addr) {
    lookupError.value = '请输入地址'
    return
  }

  let parsed
  try {
    parsed = addressToScript(addr, props.network)
  } catch (e: unknown) {
    lookupError.value = String(e)
    return
  }

  lookupScriptPubKey.value = parsed.scriptPubKey
  lookupLoading.value = true
  try {
    const utxos = await fetchAddressUtxos(props.apiBaseUrl, parsed.address)
    utxos.sort((a, b) => b.value - a.value)
    lookupUtxos.value = utxos
    const existing = existingOutpointSet()
    const sel: Record<string, boolean> = {}
    for (const u of utxos) {
      sel[utxoKey(u)] = !existing.has(utxoKey(u))
    }
    selectedUtxoKeys.value = sel
    if (utxos.length === 0) {
      lookupError.value = '该地址当前没有可用 UTXO'
    }
  } catch (e: unknown) {
    lookupError.value = String(e)
  } finally {
    lookupLoading.value = false
  }
}

async function appendSelectedAddressUtxos() {
  if (lookupLoading.value || props.offlineMode) return
  const selected = lookupUtxos.value.filter(u => selectedUtxoKeys.value[utxoKey(u)])
  const network = props.network
  lookupLoading.value = true
  lookupError.value = ''
  try {
    const prevouts = await fetchVerifiedPrevouts(props.apiBaseUrl, network, selected)
    if (!showAddrModal.value || network !== props.network || props.offlineMode) return
    const existing = existingOutpointSet()
    const appended: UiInput[] = []
    for (const [i, prev] of prevouts.entries()) {
      const key = utxoKey(selected[i])
      if (prev.scriptPubKey !== lookupScriptPubKey.value || prev.amount !== selected[i].value) {
        throw new Error(`${key} 的脚本或金额与查询结果不匹配`)
      }
      if (existing.has(key)) continue
      existing.add(key)
      appended.push(inputFromPrevout(prev))
    }
    if (appended.length > 0) {
      emit('update:inputs', [...props.inputs, ...appended])
      emit('notify', `已追加 ${appended.length} 条 UTXO`)
    }
    showAddrModal.value = false
  } catch (e: unknown) {
    lookupError.value = String(e)
  } finally {
    lookupLoading.value = false
  }
}

function commitPrevAmountExpr(inp: UiInput) {
  if (!isArithmeticExpr(inp.prevAmount)) return
  const evaluated = evalSatExpression(inp.prevAmount)
  if (evaluated !== null) {
    updateField(inp.id, 'prevAmount', String(evaluated))
  }
}

function isAutoSignableKind(kind?: string | null): boolean {
  return kind === 'P2WPKH' || kind === 'P2PKH' || kind === 'P2TR'
}

function inputScriptKind(inp: UiInput): string | null {
  return inspectPrevScript(inp.prevScriptPubKey).info?.kind ?? null
}

function onChangeSighash(inp: UiInput, code: number) {
  const def = defaultSighashForKind(inputScriptKind(inp))
  updateField(inp.id, 'sighash', code === def ? null : code)
}

function inspectPrevScript(spkHex: string): { info: ScriptInspectResult | null; err: string } {
  const trimmed = spkHex.trim()
  if (!trimmed) return { info: null, err: '' }
  try {
    return { info: inspectScriptHex(trimmed, props.network), err: '' }
  } catch (e: unknown) {
    return { info: null, err: String(e) }
  }
}
</script>

<template>
  <section class="card">
    <div class="card-header section-header">
      <div class="section-title-row">
        <h2 class="card-title">
          Inputs 输入
          <span class="badge">{{ inputs.length }}</span>
        </h2>
        <label class="rbf-toggle">
          <input type="checkbox" :checked="rbfEnabled" @change="toggleGlobalRbf" />
          <span>RBF</span>
        </label>
      </div>
      <div class="row inputs-actions">
        <button
          class="btn btn-sm btn-primary"
          :disabled="offlineMode"
          :title="offlineMode ? '离线模式已禁用链上查询' : undefined"
          @click="showAddrModal = true"
        >
          按地址查 UTXO
        </button>
        <button class="btn btn-sm" @click="addManualInput()">+ 手动输入</button>
        <button
          class="btn btn-sm inputs-batch-btn"
          :disabled="offlineMode"
          :title="offlineMode ? '离线模式已禁用链上查询' : undefined"
          @click="showBatchBox = true"
        >
          批量追加 txid:vout
        </button>
      </div>
    </div>

    <div class="card-body">
      <div v-if="inputs.length === 0" class="muted" style="text-align: center; padding: 16px 8px">
        暂无输入
      </div>

      <!-- Input cards -->
      <div v-for="(inp, idx) in inputs" :key="inp.id" class="item-card">
        <div class="item-head input-item-head">
          <div class="row input-head-title">
            <strong>Input #{{ idx }}</strong>
            <template v-if="inp.mode === 'sign' && inp.prevScriptPubKey.trim()">
              <template v-for="res in [inspectPrevScript(inp.prevScriptPubKey)]" :key="inp.id">
                <span
                  v-if="res.info"
                  class="badge"
                  :class="isAutoSignableKind(res.info.kind) ? 'badge-blue' : 'badge-amber'"
                >
                  {{ res.info.kindName }}
                </span>
                <span v-if="res.err" class="badge badge-red">脚本无效</span>
              </template>
            </template>
            <template v-else-if="inp.mode === 'custom'">
              <template v-if="inp.prevScriptPubKey.trim()">
                <template v-for="res in [inspectPrevScript(inp.prevScriptPubKey)]" :key="inp.id">
                  <span
                    v-if="res.info"
                    class="badge"
                    :class="
                      countTemplateSlots(inp) === 0 || isTemplateSupportedKind(res.info.kind)
                        ? 'badge-blue'
                        : 'badge-red'
                    "
                  >
                    {{ res.info.kindName }}
                  </span>
                  <span v-else-if="res.err" class="badge badge-red">脚本无效</span>
                </template>
              </template>
              <span v-if="countTemplateSlots(inp) > 0" class="badge badge-green">
                @sig×{{ countTemplateSlots(inp) }}
              </span>
              <span v-else class="badge">透传</span>
            </template>
            <span
              v-if="
                (inp.mode === 'sign' || (inp.mode === 'custom' && countTemplateSlots(inp) > 0)) &&
                effectiveSighash(inp.sighash, inputScriptKind(inp)) !==
                  defaultSighashForKind(inputScriptKind(inp))
              "
              class="badge badge-amber"
            >
              {{ sighashShortName(effectiveSighash(inp.sighash, inputScriptKind(inp))) }}
            </span>
          </div>

          <div class="segmented input-mode-seg">
            <button
              :class="{ active: inp.mode === 'sign' }"
              @click="updateField(inp.id, 'mode', 'sign')"
            >
              自动签名
            </button>
            <button
              :class="{ active: inp.mode === 'custom' }"
              @click="updateField(inp.id, 'mode', 'custom')"
            >
              自定义脚本
            </button>
          </div>

          <div class="row input-head-actions">
            <button
              class="btn btn-sm"
              :disabled="inp.fetching || offlineMode"
              :title="offlineMode ? '离线模式已禁用链上拉取' : undefined"
              @click="fetchSingleInput(inp)"
            >
              {{ inp.fetching ? '拉取中...' : '拉取链上数据' }}
            </button>
            <button class="btn btn-sm btn-danger" @click="removeInput(inp.id)">删除</button>
          </div>
        </div>

        <div v-if="inp.fetchError" class="alert alert-danger">{{ inp.fetchError }}</div>

        <div class="outpoint-row">
          <div class="field">
            <label class="field-label">Outpoint TXID</label>
            <input
              class="input mono"
              :value="inp.outpointTxId"
              @input="updateField(inp.id, 'outpointTxId', ($event.target as HTMLInputElement).value)"
            />
          </div>
          <div class="field">
            <label class="field-label">Vout</label>
            <input
              class="input mono"
              inputmode="numeric"
              :value="inp.outpointIndex"
              @input="updateField(inp.id, 'outpointIndex', ($event.target as HTMLInputElement).value)"
            />
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label">
              <span
                style="white-space: nowrap"
                :title="
                  inp.mode === 'custom' && countTemplateSlots(inp) === 0
                    ? '透传输入的金额仅用于矿工费参考计算'
                    : undefined
                "
              >
                PrevAmount (sat)<template
                  v-if="inp.mode === 'custom' && countTemplateSlots(inp) === 0"
                >
                  <span class="muted" style="font-weight: 400"> (参考)</span>
                </template>
              </span>
              <span
                v-if="(parseUInt(inp.prevAmount) ?? evalSatExpression(inp.prevAmount)) !== null"
                class="muted"
                style="white-space: nowrap"
              >
                <template v-if="isArithmeticExpr(inp.prevAmount)">
                  = {{ evalSatExpression(inp.prevAmount) }} sat ·
                </template>
                {{ formatBtc((parseUInt(inp.prevAmount) ?? evalSatExpression(inp.prevAmount))!) }}
              </span>
            </label>
            <input
              class="input mono"
              :value="inp.prevAmount"
              @input="updateField(inp.id, 'prevAmount', ($event.target as HTMLInputElement).value)"
              @blur="commitPrevAmountExpr(inp)"
              @keydown.enter="commitPrevAmountExpr(inp)"
            />
          </div>

          <div class="field">
            <div class="field-label">
              <span class="label-inline" style="white-space: nowrap">
                <span>
                  PrevScriptPubKey (hex)<template
                    v-if="inp.mode === 'custom' && countTemplateSlots(inp) === 0"
                  >
                    <span class="muted" style="font-weight: 400"> (可选)</span>
                  </template>
                </span>
                <IconBtn
                  v-if="inp.prevScriptPubKey.trim()"
                  title="查看 prevScriptPubKey 脚本"
                  @click="
                    emit('inspect', {
                      title: `Input #${idx} prevScriptPubKey`,
                      hex: inp.prevScriptPubKey,
                    })
                  "
                />
              </span>
            </div>
            <input
              class="input mono"
              :value="inp.prevScriptPubKey"
              @input="updateField(inp.id, 'prevScriptPubKey', ($event.target as HTMLInputElement).value)"
            />
          </div>
        </div>

        <!-- Decoded prevout source address (neutral info line) -->
        <template v-if="inp.prevScriptPubKey.trim()">
          <template v-for="res in [inspectPrevScript(inp.prevScriptPubKey)]" :key="inp.id">
            <div v-if="res.info?.address" class="addr-in mono">
              <span class="badge" style="margin-right: 6px">来源</span>{{ res.info.address }}
            </div>
            <div
              v-if="inp.mode === 'sign' && res.info && !isAutoSignableKind(res.info.kind)"
              class="alert alert-warning"
            >
              <div class="row" style="justify-content: space-between; align-items: center">
                <span>
                  该脚本类型为 {{ res.info.kindName }}，自动签名仅支持 P2WPKH / P2PKH / P2TR (Key-Path)。
                </span>
                <button
                  class="btn btn-sm btn-primary"
                  @click="updateField(inp.id, 'mode', 'custom')"
                >
                  切换为「自定义脚本」
                </button>
              </div>
            </div>
            <div
              v-if="
                inp.mode === 'custom' &&
                countTemplateSlots(inp) > 0 &&
                res.info &&
                !isTemplateSupportedKind(res.info.kind)
              "
              class="alert alert-danger"
            >
              @sig 占位符仅支持 P2WSH / P2SH / P2SH-P2WSH / P2SH-P2WPKH（不支持裸脚本与 P2TR script-path）。
            </div>
          </template>
        </template>

        <!-- Unified custom script / passthrough editor -->
        <template v-if="inp.mode === 'custom'">
          <!-- scriptSig (stack items or raw hex escape hatch; hidden for pure P2WSH unless non-empty) -->
          <div
            v-if="
              inputScriptKind(inp) !== 'P2WSH' ||
              inp.scriptSig.trim() !== '' ||
              inp.scriptSigItems.length > 0
            "
            class="field"
          >
            <div class="field-label stack-field-label">
              <span class="label-inline" style="gap: 8px; flex-wrap: wrap">
                <span>
                  {{
                    inp.scriptSigMode === 'items'
                      ? `scriptSigItems (${inp.scriptSigItems.length})`
                      : 'scriptSig (hex)'
                  }}
                </span>
                <div class="segmented">
                  <button
                    :class="{ active: inp.scriptSigMode === 'items' }"
                    @click="updateField(inp.id, 'scriptSigMode', 'items')"
                  >
                    栈项
                  </button>
                  <button
                    :class="{ active: inp.scriptSigMode === 'raw' }"
                    @click="updateField(inp.id, 'scriptSigMode', 'raw')"
                  >
                    原始 Hex
                  </button>
                </div>
                <IconBtn
                  v-if="inp.scriptSigMode === 'raw' && inp.scriptSig.trim()"
                  title="查看 scriptSig 脚本"
                  @click="emit('inspect', { title: `Input #${idx} scriptSig`, hex: inp.scriptSig })"
                />
              </span>
              <span v-if="inp.scriptSigMode === 'items'" class="row stack-add-btns" style="gap: 6px">
                <button class="btn btn-sm" @click="addScriptSigItem(inp.id)">+ Hex 项</button>
                <button class="btn btn-sm btn-primary" @click="addScriptSigSlot(inp.id)">
                  + @sig
                </button>
              </span>
            </div>

            <template v-if="inp.scriptSigMode === 'raw'">
              <input
                class="input mono"
                :value="inp.scriptSig"
                @input="updateField(inp.id, 'scriptSig', ($event.target as HTMLInputElement).value)"
              />
            </template>

            <template v-else>
              <div v-if="inp.scriptSigItems.length === 0" class="muted" style="font-size: 13px">
                Legacy P2SH 请添加解锁项并以 redeemScript 结尾；SegWit / P2SH-SegWit 可留空。
              </div>
              <div v-for="(item, si) in inp.scriptSigItems" :key="si" class="mini-row" style="gap: 6px">
                <template v-if="isSigPlaceholder(item)">
                  <div class="sig-slot-row">
                    <span class="muted mono stack-idx">#{{ si }}</span>
                    <span class="badge badge-green sig-slot-badge">@sig</span>
                    <input
                      class="input input-sm mono sig-slot-pubkey"
                      placeholder="签名者公钥 hex (33B 压缩 / 65B 非压缩)"
                      :value="parseSigPlaceholderUi(item)?.pubkey ?? ''"
                      @input="
                        updateSigSlotPart(inp.id, 'scriptSigItems', si, item, {
                          pubkey: ($event.target as HTMLInputElement).value,
                        })
                      "
                    />
                    <select
                      class="select input-sm sig-slot-sighash"
                      :value="parseSigPlaceholderUi(item)?.sighashSym ?? ''"
                      @change="
                        updateSigSlotPart(inp.id, 'scriptSigItems', si, item, {
                          sighashSym: ($event.target as HTMLSelectElement).value,
                        })
                      "
                    >
                      <option v-for="opt in SIG_SYMBOL_OPTIONS" :key="opt.value" :value="opt.value">
                        {{ opt.label }}
                      </option>
                    </select>
                    <button
                      class="btn btn-sm btn-danger"
                      @click="removeScriptSigItem(inp.id, si)"
                    >
                      ×
                    </button>
                  </div>
                  <div v-if="loadedPubkeys.length > 0" class="row sig-quick-keys">
                    <span class="muted" style="font-size: 12.5px">快速选 Key：</span>
                    <button
                      v-for="kp in loadedPubkeys"
                      :key="kp.keyIndex"
                      class="btn btn-sm"
                      @click="
                        updateSigSlotPart(inp.id, 'scriptSigItems', si, item, {
                          pubkey: kp.pubkeyHex,
                        })
                      "
                    >
                      Key #{{ kp.keyIndex }} ({{ shortHex(kp.pubkeyHex, 6, 4) }})
                    </button>
                  </div>
                </template>
                <template v-else>
                  <div class="stack-hex-row">
                    <span class="muted mono stack-idx">#{{ si }}</span>
                    <input
                      class="input input-sm mono"
                      style="flex: 1; min-width: 0"
                      :value="item"
                      @input="updateScriptSigItem(inp.id, si, ($event.target as HTMLInputElement).value)"
                    />
                    <IconBtn
                      v-if="item.trim()"
                      title="查看 scriptSigItems 项脚本"
                      @click="emit('inspect', { title: `Input #${idx} scriptSigItems[${si}]`, hex: item })"
                    />
                    <button class="btn btn-sm btn-danger" @click="removeScriptSigItem(inp.id, si)">×</button>
                  </div>
                </template>
              </div>
            </template>
          </div>

          <!-- Witness (supports both @sig placeholders and raw passthrough hex items) -->
          <div class="field">
            <div class="field-label">
              <span>Witness ({{ inp.witness.length }})</span>
              <span class="row" style="gap: 6px">
                <button class="btn btn-sm" @click="addWitnessItem(inp.id)">+ Hex 项</button>
                <button class="btn btn-sm btn-primary" @click="addWitnessSigSlot(inp.id)">
                  + @sig
                </button>
              </span>
            </div>
            <div v-if="inp.witness.length === 0" class="muted" style="font-size: 13px">
              暂无 witness 项（P2WSH / P2SH-P2WSH 请以 witnessScript 结尾；纯 Legacy 请留空）。
            </div>
            <div v-for="(w, wi) in inp.witness" :key="wi" class="mini-row" style="gap: 6px">
              <template v-if="isSigPlaceholder(w)">
                <div class="sig-slot-row">
                  <span class="muted mono stack-idx">#{{ wi }}</span>
                  <span class="badge badge-green sig-slot-badge">@sig</span>
                  <input
                    class="input input-sm mono sig-slot-pubkey"
                    placeholder="签名者压缩公钥 hex (33B，02/03 开头)"
                    :value="parseSigPlaceholderUi(w)?.pubkey ?? ''"
                    @input="
                      updateSigSlotPart(inp.id, 'witness', wi, w, {
                        pubkey: ($event.target as HTMLInputElement).value,
                      })
                    "
                  />
                  <select
                    class="select input-sm sig-slot-sighash"
                    :value="parseSigPlaceholderUi(w)?.sighashSym ?? ''"
                    @change="
                      updateSigSlotPart(inp.id, 'witness', wi, w, {
                        sighashSym: ($event.target as HTMLSelectElement).value,
                      })
                    "
                  >
                    <option v-for="opt in SIG_SYMBOL_OPTIONS" :key="opt.value" :value="opt.value">
                      {{ opt.label }}
                    </option>
                  </select>
                  <button
                    class="btn btn-sm btn-danger sig-slot-del"
                    @click="removeWitnessItem(inp.id, wi)"
                  >
                    ×
                  </button>
                </div>
                <div v-if="loadedPubkeys.length > 0" class="row sig-quick-keys">
                  <span class="muted" style="font-size: 12.5px">快速选 Key：</span>
                  <button
                    v-for="kp in loadedPubkeys"
                    :key="kp.keyIndex"
                    class="btn btn-sm"
                    @click="
                      updateSigSlotPart(inp.id, 'witness', wi, w, {
                        pubkey: kp.compressedPubkeyHex,
                      })
                    "
                  >
                    Key #{{ kp.keyIndex }} ({{ shortHex(kp.compressedPubkeyHex, 6, 4) }})
                  </button>
                </div>
              </template>
              <template v-else>
                <div class="stack-hex-row">
                  <span class="muted mono stack-idx">#{{ wi }}</span>
                  <input
                    class="input input-sm mono"
                    style="flex: 1; min-width: 0"
                    :value="w"
                    @input="updateWitnessItem(inp.id, wi, ($event.target as HTMLInputElement).value)"
                  />
                  <IconBtn
                    v-if="w.trim()"
                    title="查看 Witness 项脚本"
                    @click="emit('inspect', { title: `Input #${idx} witness[${wi}]`, hex: w })"
                  />
                  <button class="btn btn-sm btn-danger" @click="removeWitnessItem(inp.id, wi)">×</button>
                </div>
              </template>
            </div>
          </div>
        </template>

        <!-- Per-input foldable advanced sequence & sighash -->
        <div class="fold-block">
          <button
            type="button"
            class="fold-toggle"
            :aria-expanded="inp.showAdvanced"
            @click="updateField(inp.id, 'showAdvanced', !inp.showAdvanced)"
          >
            <span>
              {{
                inp.mode === 'sign' || (inp.mode === 'custom' && countTemplateSlots(inp) > 0)
                  ? '高级选项 (Sequence / SigHash)'
                  : '高级选项 (Sequence)'
              }}
            </span>
          </button>
          <div v-if="inp.showAdvanced" class="fold-body">
            <div class="field">
              <label class="field-label">
                <span>Sequence (u32 / 0x hex)</span>
                <span v-if="parseU32(inp.sequence) !== null" class="muted mono" style="font-size: 12.5px">
                  {{ formatHexU32(parseU32(inp.sequence)!) }} · {{ describeSequence(parseU32(inp.sequence)!) }}
                </span>
              </label>
              <input
                class="input input-sm mono"
                :value="inp.sequence"
                @input="updateField(inp.id, 'sequence', ($event.target as HTMLInputElement).value)"
              />
              <div class="row seq-presets" style="gap: 6px; margin-top: 2px">
                <button
                  v-for="preset in SEQUENCE_PRESETS"
                  :key="preset.value"
                  class="btn btn-sm"
                  :class="parseU32(inp.sequence) === preset.value ? 'btn-primary' : ''"
                  @click="updateField(inp.id, 'sequence', String(preset.value))"
                >
                  {{ preset.label }}
                </button>
              </div>
            </div>

            <div
              v-if="inp.mode === 'sign' || (inp.mode === 'custom' && countTemplateSlots(inp) > 0)"
              class="field"
            >
              <label class="field-label">
                <span>SigHash Type{{ inp.mode === 'custom' ? '（@sig 默认继承）' : '' }}</span>
                <span
                  v-if="
                    effectiveSighash(inp.sighash, inputScriptKind(inp)) !==
                    defaultSighashForKind(inputScriptKind(inp))
                  "
                  style="color: var(--warning); font-weight: 600"
                >
                  非默认（将写入未签名 JSON）
                </span>
              </label>
              <select
                class="select input-sm"
                :value="effectiveSighash(inp.sighash, inputScriptKind(inp))"
                @change="onChangeSighash(inp, Number(($event.target as HTMLSelectElement).value))"
              >
                <option
                  v-for="opt in inputScriptKind(inp) === 'P2TR' ? SIGHASH_OPTIONS_P2TR : SIGHASH_OPTIONS"
                  :key="opt.code"
                  :value="opt.code"
                >
                  {{ opt.label }}
                </option>
              </select>
            </div>
          </div>
        </div>
      </div>

      <!-- Global TX advanced fields -->
      <div class="fold-block">
        <button
          type="button"
          class="fold-toggle"
          :aria-expanded="showTxAdvanced"
          @click="showTxAdvanced = !showTxAdvanced"
        >
          <span>交易高级字段 (version / lockTime)</span>
        </button>
        <div v-if="showTxAdvanced" class="grid-2 fold-body-grid">
          <div class="field">
            <label class="field-label">Version</label>
            <input
              class="input input-sm mono"
              inputmode="numeric"
              :value="version"
              @input="emit('update:version', ($event.target as HTMLInputElement).value)"
            />
          </div>
          <div class="field">
            <label class="field-label">LockTime</label>
            <input
              class="input input-sm mono"
              inputmode="numeric"
              :value="lockTime"
              @input="emit('update:lockTime', ($event.target as HTMLInputElement).value)"
            />
          </div>
        </div>
      </div>
    </div>

    <!-- Batch txid:vout Modal -->
    <div v-if="showBatchBox" class="modal-backdrop" @click.self="showBatchBox = false">
      <div class="modal-card">
        <div class="card-header">
          <h3 class="card-title">批量追加 txid:vout（{{ network }}）</h3>
          <button class="btn btn-sm" @click="showBatchBox = false">关闭</button>
        </div>
        <div class="modal-body">
          <div class="field">
            <label class="field-label">
              <span>每行一条 <code>txid:vout</code>（支持 <code>#</code> 注释，追加到现有输入末尾）</span>
            </label>
            <textarea v-model="batchText" class="textarea mono" rows="6" />
          </div>
          <div v-if="batchError" class="alert alert-danger">{{ batchError }}</div>
        </div>
        <div class="modal-footer">
          <button class="btn" @click="showBatchBox = false">取消</button>
          <button class="btn btn-primary" :disabled="batchLoading" @click="runBatchAppend">
            {{ batchLoading ? '拉取中...' : '拉取并追加' }}
          </button>
        </div>
      </div>
    </div>

    <!-- Address UTXO Lookup Modal -->
    <div v-if="showAddrModal" class="modal-backdrop" @click.self="showAddrModal = false">
      <div class="modal-card">
        <div class="card-header">
          <h3 class="card-title">按地址查询 UTXO（{{ network }}）</h3>
          <button class="btn btn-sm" @click="showAddrModal = false">关闭</button>
        </div>
        <div class="modal-body">
          <div class="row" style="flex-wrap: nowrap">
            <input v-model="lookupAddress" :disabled="lookupLoading" @input="lookupUtxos = []" class="input mono" @keyup.enter="runAddressLookup" />
            <button class="btn btn-primary" :disabled="lookupLoading" @click="runAddressLookup">
              {{ lookupLoading ? '查询中...' : '查询' }}
            </button>
          </div>

          <div v-if="lookupError" class="alert alert-danger">{{ lookupError }}</div>

          <div v-if="lookupUtxos.length > 0" class="mini-list">
            <div class="muted">共 {{ lookupUtxos.length }} 个 UTXO，勾选后追加到输入：</div>
            <label
              v-for="u in lookupUtxos"
              :key="utxoKey(u)"
              class="mini-row"
              style="cursor: pointer; flex-direction: row; align-items: center; gap: 10px"
            >
              <input v-model="selectedUtxoKeys[utxoKey(u)]" :disabled="lookupLoading" type="checkbox" />
              <div style="flex: 1; min-width: 0">
                <div class="row" style="justify-content: space-between">
                  <strong class="mono">{{ formatSats(u.value) }}</strong>
                  <span class="badge" :class="u.status.confirmed ? 'badge-green' : 'badge-amber'">
                    {{ u.status.confirmed ? `已确认 #${u.status.block_height}` : '未确认' }}
                  </span>
                </div>
                <div class="muted mono" style="font-size: 12.5px">{{ u.txid }}:{{ u.vout }}</div>
              </div>
            </label>
          </div>
        </div>
        <div class="modal-footer">
          <button class="btn" @click="showAddrModal = false">取消</button>
          <button
            class="btn btn-primary"
            :disabled="lookupLoading || lookupUtxos.length === 0"
            @click="appendSelectedAddressUtxos"
          >
            追加已选 UTXO
          </button>
        </div>
      </div>
    </div>
  </section>
</template>
