<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import type {
  DryRunReport,
  LoadedPubkeyOption,
  NetworkId,
  PartialSignResult,
  TxJson,
} from '../types'
import { inspectWifsAndTx, signPartialTxJson, signTxJson } from '../wasmClient'
import {
  copyToClipboard,
  defaultSighashForKind,
  downloadTextFile,
  formatSats,
  isNonAllSighash,
  shortHex,
  SIGHASH_OPTIONS,
  SIGHASH_OPTIONS_P2TR,
} from '../utils/format'

const props = defineProps<{
  txJson: TxJson | null
  network: NetworkId
  blockingErrors: string[]
}>()

const emit = defineEmits<{
  (e: 'signed', hex: string): void
  (e: 'updateSighash', payload: { index: number; sighash: number | null }): void
  (e: 'updateKeys', keys: LoadedPubkeyOption[]): void
  (e: 'loadPartialJson', txJson: TxJson): void
  (e: 'notify', msg: string): void
}>()

// Strictly in-memory only, always plaintext
const wifsText = ref('')
const allowPartial = ref(false)
const signError = ref('')
const lastOutcomeText = ref('')
const partialResult = ref<PartialSignResult | null>(null)
let outcomeTimer: number | undefined

function clearOutcomeTimer() {
  if (outcomeTimer !== undefined) {
    window.clearTimeout(outcomeTimer)
    outcomeTimer = undefined
  }
}

const wifLines = computed(() => wifsText.value.split(/\r?\n/))
const hasAnyWif = computed(() => wifLines.value.some((l) => l.trim().length > 0))

const dryRun = computed<{ report: DryRunReport | null; error: string }>(() => {
  if (!props.txJson) return { report: null, error: '' }
  try {
    const report = inspectWifsAndTx(props.txJson, wifLines.value, props.network)
    return { report, error: '' }
  } catch (e: unknown) {
    return { report: null, error: String(e) }
  }
})

watch(
  () => dryRun.value.report?.keys,
  (keys) => {
    const opts: LoadedPubkeyOption[] = []
    for (const k of keys ?? []) {
      if (k.valid && k.keyIndex !== null && k.pubkeyHex && k.compressedPubkeyHex) {
        opts.push({
          keyIndex: k.keyIndex,
          pubkeyHex: k.pubkeyHex,
          compressedPubkeyHex: k.compressedPubkeyHex,
          compressed: Boolean(k.compressed),
        })
      }
    }
    emit('updateKeys', opts)
  },
  { immediate: true },
)

watch([() => props.txJson, wifsText], () => {
  clearOutcomeTimer()
  lastOutcomeText.value = ''
  signError.value = ''
})

onBeforeUnmount(() => {
  clearOutcomeTimer()
  emit('updateKeys', [])
})

const invalidKeyErrors = computed(() =>
  (dryRun.value.report?.keys || []).filter((k) => !k.valid),
)

const canSign = computed(() => {
  if (!props.txJson || props.blockingErrors.length > 0) return false
  if (invalidKeyErrors.value.length > 0) return false
  const rep = dryRun.value.report
  if (!rep) return false
  if (rep.summary.invalidScript > 0) return false
  if (
    !allowPartial.value &&
    (rep.summary.missingKey > 0 || rep.summary.partialKey > 0 || rep.summary.unsupported > 0)
  ) {
    return false
  }
  return rep.summary.signable > 0 || rep.summary.satisfied > 0
})

const canPartialExport = computed(() => {
  if (!props.txJson || props.blockingErrors.length > 0) return false
  if (invalidKeyErrors.value.length > 0) return false
  const rep = dryRun.value.report
  if (!rep || rep.summary.invalidScript > 0) return false
  const hasMatchedSlotOrInput = rep.summary.signable > 0 || rep.summary.partialKey > 0
  const hasUnmatched = rep.summary.partialKey > 0 || rep.summary.missingKey > 0
  return hasMatchedSlotOrInput && hasUnmatched
})

function clearKeys() {
  clearOutcomeTimer()
  wifsText.value = ''
  signError.value = ''
  lastOutcomeText.value = ''
  partialResult.value = null
  emit('notify', '已清空私钥')
}

function setInputSighash(idx: number, code: number, inputType: string) {
  const def = defaultSighashForKind(inputType)
  emit('updateSighash', { index: idx, sighash: code === def ? null : code })
}

async function copyPubkey(pk: string) {
  await copyToClipboard(pk)
  emit('notify', '已复制公钥 hex')
}

function runHotSign() {
  clearOutcomeTimer()
  signError.value = ''
  lastOutcomeText.value = ''
  partialResult.value = null
  if (!props.txJson) return
  try {
    const res = signTxJson(
      props.txJson,
      wifLines.value,
      props.network,
      [],
      allowPartial.value,
    )
    const parts = [
      `已签 ${res.outcome.signed.length} 条`,
      res.outcome.kept.length > 0 ? `透传 ${res.outcome.kept.length} 条` : '',
      res.outcome.unrecognized.length > 0 ? `未匹配 ${res.outcome.unrecognized.length} 条` : '',
    ].filter(Boolean)
    lastOutcomeText.value = `签名完成（${parts.join('，')}），TXID: ${shortHex(res.txid, 12, 8)}`
    outcomeTimer = window.setTimeout(() => {
      lastOutcomeText.value = ''
      outcomeTimer = undefined
    }, 4000)
    emit('signed', res.signedHex)
    emit('notify', '热签完成，已填入「回填核对与广播」卡片')
  } catch (e: unknown) {
    signError.value = String(e)
  }
}

function runPartialSignJson() {
  signError.value = ''
  lastOutcomeText.value = ''
  partialResult.value = null
  if (!props.txJson) return
  try {
    const res = signPartialTxJson(props.txJson, wifLines.value, props.network, [])
    partialResult.value = res
    emit(
      'notify',
      `已生成半签名 JSON（已签 ${res.signedSlots} 槽，剩余 ${res.remainingSlots} 槽）`,
    )
  } catch (e: unknown) {
    signError.value = String(e)
  }
}

async function copyPartialJson() {
  if (!partialResult.value) return
  await copyToClipboard(partialResult.value.minifiedJson)
  emit('notify', '已复制半签名紧凑 JSON')
}

function downloadPartialJson() {
  if (!partialResult.value) return
  downloadTextFile(
    `partial-signed-${props.network}.json`,
    partialResult.value.prettyJson + '\n',
  )
}

function applyPartialToEditor() {
  if (!partialResult.value) return
  emit('loadPartialJson', partialResult.value.txJson)
  partialResult.value = null
}
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 12px">
    <div class="field">
      <label class="field-label">
        <span>WIF 私钥（每行一把，{{ network }}，仅存于内存）</span>
        <button v-if="hasAnyWif" class="btn btn-sm btn-danger" @click="clearKeys">
          清空私钥
        </button>
      </label>
      <textarea
        v-model="wifsText"
        class="textarea mono"
        rows="3"
        autocomplete="off"
        autocorrect="off"
        autocapitalize="off"
        spellcheck="false"
      />
    </div>

    <!-- Loaded keys status -->
    <div v-if="dryRun.report && dryRun.report.keys.length > 0" class="mini-list">
      <div class="field-label">已解析私钥 ({{ dryRun.report.keys.length }})</div>
      <div v-for="k in dryRun.report.keys" :key="k.lineIndex" class="mini-row">
        <template v-if="k.valid">
          <div class="row" style="justify-content: space-between">
            <strong>Key #{{ k.keyIndex }}</strong>
            <span class="row" style="gap: 6px">
              <button
                v-if="k.pubkeyHex"
                class="btn btn-sm"
                @click="copyPubkey(k.pubkeyHex)"
              >
                复制公钥
              </button>
              <span class="badge badge-green">{{ k.compressed ? '压缩公钥' : '非压缩公钥' }}</span>
            </span>
          </div>
          <div v-if="k.pubkeyHex" class="muted mono" style="font-size: 12.5px">
            PubKey: {{ shortHex(k.pubkeyHex, 14, 12) }}
          </div>
          <div v-if="k.p2wpkh" class="mono" style="font-size: 13px">
            P2WPKH: {{ k.p2wpkh }}
          </div>
          <div v-if="k.p2tr" class="mono" style="font-size: 13px">
            P2TR: {{ k.p2tr }}
          </div>
          <div v-if="k.p2pkh" class="muted mono" style="font-size: 13px">
            P2PKH: {{ k.p2pkh }}
          </div>
        </template>
        <template v-else>
          <div class="row" style="justify-content: space-between">
            <strong style="color: var(--danger)">第 {{ k.lineIndex + 1 }} 行无效</strong>
            <span class="badge badge-red">错误</span>
          </div>
          <div style="color: var(--danger); font-size: 13px">{{ k.error }}</div>
        </template>
      </div>
    </div>

    <!-- Dry-run input match table with per-input Sighash & @sig slot breakdown -->
    <div v-if="dryRun.report" class="mini-list">
      <div class="field-label">
        <span>输入匹配预检 (Dry-run)</span>
        <span class="row" style="gap: 4px">
          <span class="badge badge-green">可签 {{ dryRun.report.summary.signable }}</span>
          <span v-if="dryRun.report.summary.partialKey > 0" class="badge badge-amber">
            部分 {{ dryRun.report.summary.partialKey }}
          </span>
          <span v-if="dryRun.report.summary.missingKey > 0" class="badge badge-red">
            缺 Key {{ dryRun.report.summary.missingKey }}
          </span>
          <span v-if="dryRun.report.summary.satisfied > 0" class="badge">
            透传 {{ dryRun.report.summary.satisfied }}
          </span>
          <span v-if="dryRun.report.summary.unsupported > 0" class="badge badge-amber">
            不支持 {{ dryRun.report.summary.unsupported }}
          </span>
        </span>
      </div>

      <div v-if="dryRun.report.inputs.length === 0" class="muted">暂无输入</div>
      <div v-for="inp in dryRun.report.inputs" :key="inp.index" class="mini-row">
        <div class="row" style="justify-content: space-between">
          <span class="mono">
            <strong>#{{ inp.index }}</strong> {{ shortHex(inp.prevout, 10, 8) }}
          </span>
          <span v-if="inp.amount !== null" class="muted mono">{{ formatSats(inp.amount) }}</span>
        </div>

        <template v-if="inp.status.state === 'signable'">
          <div class="row" style="justify-content: space-between">
            <span class="row" style="gap: 6px">
              <span class="badge badge-green">可签名</span>
              <span class="badge badge-blue">{{ inp.status.inputType }}</span>
              <span v-if="!inp.status.slots || inp.status.slots.length === 0">
                Key #{{ inp.status.keyIndex }}
              </span>
              <span v-else class="muted">{{ inp.status.slots.length }} 个 @sig 槽</span>
            </span>
            <select
              v-if="!inp.status.slots || inp.status.slots.length === 0"
              class="select input-sm"
              :style="
                inp.sighash !== defaultSighashForKind(inp.status.inputType)
                  ? 'width: auto; border-color: #f59e0b; background: #fffbeb; color: #b45309; font-weight: 600'
                  : 'width: auto'
              "
              :value="inp.sighash"
              @change="
                setInputSighash(
                  inp.index,
                  Number(($event.target as HTMLSelectElement).value),
                  inp.status.inputType,
                )
              "
            >
              <option
                v-for="opt in inp.status.inputType === 'P2TR' ? SIGHASH_OPTIONS_P2TR : SIGHASH_OPTIONS"
                :key="opt.code"
                :value="opt.code"
              >
                {{ opt.label }}
              </option>
            </select>
          </div>
          <div v-if="inp.status.address" class="addr-in mono">{{ inp.status.address }}</div>
          <div
            v-for="sl in inp.status.slots ?? []"
            :key="`${sl.location}-${sl.slotIndex}`"
            class="row mono"
            style="font-size: 12.5px; justify-content: space-between"
          >
            <span>
              {{ sl.location === 'witness' ? 'wit' : 'sig' }}[{{ sl.slotIndex }}]
              {{ shortHex(sl.pubkey, 8, 6) }}
              <span
                class="badge"
                :class="isNonAllSighash(sl.sighash) ? 'badge-amber' : ''"
              >
                {{ sl.sighashSymbol }}
              </span>
            </span>
            <span class="badge badge-green">Key #{{ sl.keyIndex }}</span>
          </div>
        </template>

        <template v-else-if="inp.status.state === 'partialKey'">
          <div class="row" style="gap: 6px">
            <span class="badge badge-amber">部分匹配</span>
            <span class="badge badge-blue">{{ inp.status.inputType }}</span>
            <span class="muted">
              {{ inp.status.slots.filter((s) => s.keyIndex !== null).length }}/{{
                inp.status.slots.length
              }}
              个 @sig 已匹配
            </span>
          </div>
          <div v-if="inp.status.address" class="addr-in mono">{{ inp.status.address }}</div>
          <div
            v-for="sl in inp.status.slots"
            :key="`${sl.location}-${sl.slotIndex}`"
            class="row mono"
            style="font-size: 12.5px; justify-content: space-between"
          >
            <span>
              {{ sl.location === 'witness' ? 'wit' : 'sig' }}[{{ sl.slotIndex }}]
              {{ shortHex(sl.pubkey, 8, 6) }}
              <span
                class="badge"
                :class="isNonAllSighash(sl.sighash) ? 'badge-amber' : ''"
              >
                {{ sl.sighashSymbol }}
              </span>
            </span>
            <span v-if="sl.keyIndex !== null" class="badge badge-green">
              Key #{{ sl.keyIndex }}
            </span>
            <span v-else class="badge badge-red">缺 Key</span>
          </div>
        </template>

        <template v-else-if="inp.status.state === 'missingKey'">
          <div class="row" style="gap: 6px">
            <span class="badge badge-red">缺失 Key</span>
            <span class="badge">{{ inp.status.inputType }}</span>
            <span style="color: var(--danger)">未提供对应私钥</span>
          </div>
          <div v-if="inp.status.address" class="addr-in mono">
            需要地址：{{ inp.status.address }}
          </div>
          <div
            v-for="sl in inp.status.slots ?? []"
            :key="`${sl.location}-${sl.slotIndex}`"
            class="row mono"
            style="font-size: 12.5px; justify-content: space-between"
          >
            <span>
              {{ sl.location === 'witness' ? 'wit' : 'sig' }}[{{ sl.slotIndex }}]
              {{ shortHex(sl.pubkey, 8, 6) }}
              <span
                class="badge"
                :class="isNonAllSighash(sl.sighash) ? 'badge-amber' : ''"
              >
                {{ sl.sighashSymbol }}
              </span>
            </span>
            <span class="badge badge-red">缺 Key</span>
          </div>
        </template>

        <template v-else-if="inp.status.state === 'satisfied'">
          <div class="row" style="gap: 6px">
            <span class="badge">已满足（透传，不干涉）</span>
          </div>
        </template>

        <template v-else-if="inp.status.state === 'unsupported'">
          <div class="row" style="gap: 6px">
            <span class="badge badge-amber">不支持自动签名</span>
            <span class="badge">{{ inp.status.scriptKind }}</span>
          </div>
          <div v-if="inp.status.address" class="addr-in mono">
            {{ inp.status.address }}
          </div>
        </template>

        <template v-else>
          <div class="row" style="gap: 6px">
            <span class="badge badge-red">脚本无效</span>
            <span style="color: var(--danger)">{{ inp.status.error }}</span>
          </div>
        </template>
      </div>
    </div>

    <div v-if="dryRun.error" class="alert alert-danger">{{ dryRun.error }}</div>

    <label
      v-if="
        dryRun.report &&
        (dryRun.report.summary.missingKey > 0 ||
          dryRun.report.summary.partialKey > 0 ||
          dryRun.report.summary.unsupported > 0)
      "
      class="row"
      style="gap: 6px; font-size: 13.5px; cursor: pointer"
    >
      <input v-model="allowPartial" type="checkbox" />
      <span>允许部分签名</span>
    </label>

    <div class="row">
      <button class="btn btn-primary" style="flex: 1" :disabled="!canSign" @click="runHotSign">
        一键热签所有可签输入
      </button>
      <button
        v-if="canPartialExport"
        class="btn"
        @click="runPartialSignJson"
      >
        导出半签名 JSON
      </button>
    </div>

    <!-- Partially-signed JSON output for multi-party cosigning -->
    <div v-if="partialResult" class="mini-row" style="background: var(--surface-subtle); gap: 8px">
      <div class="row" style="justify-content: space-between">
        <strong>半签名 JSON（多人协作）</strong>
        <span class="badge badge-amber">
          已签 {{ partialResult.signedSlots }} · 剩余 {{ partialResult.remainingSlots }}
        </span>
      </div>
      <div class="row" style="gap: 6px">
        <button class="btn btn-sm btn-primary" @click="copyPartialJson">复制紧凑 JSON</button>
        <button class="btn btn-sm" @click="downloadPartialJson">下载 .json</button>
        <button class="btn btn-sm" @click="applyPartialToEditor">载入编辑器</button>
      </div>
    </div>

    <div v-if="signError" class="alert alert-danger">{{ signError }}</div>
    <div v-if="lastOutcomeText" class="alert alert-success">{{ lastOutcomeText }}</div>
  </div>
</template>
