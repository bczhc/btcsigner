<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import Sortable from 'sortablejs'
import type {
  BuiltScriptResult,
  LoadedPubkeyOption,
  NetworkId,
  OpcodeInfo,
  ScriptAddressResult,
  ScriptStep,
} from '../types'
import {
  compileScriptSteps,
  formatScriptSteps,
  listScriptOpcodes,
  parseAndCompileScriptText,
  scriptToP2shP2wsh,
} from '../wasmClient'
import { copyToClipboard, newId } from '../utils/format'
import IconBtn from './IconBtn.vue'
import OpcodeInput from './OpcodeInput.vue'

type ModalTab = 'list' | 'text' | 'raw'
type StepOp = ScriptStep['op']

interface UiScriptStep {
  id: string
  op: StepOp
  value: string
}

const props = defineProps<{
  open: boolean
  initialHex?: string
  network: NetworkId
  loadedPubkeys: LoadedPubkeyOption[]
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'useAddress', payload: { address: string; scriptPubKey: string; kind: 'P2SH' | 'P2WSH' }): void
  (e: 'inspect', payload: { title: string; hex: string }): void
  (e: 'notify', msg: string): void
}>()

const opcodes: OpcodeInfo[] = listScriptOpcodes()

const activeTab = ref<ModalTab>('list')
const steps = ref<UiScriptStep[]>([])
const scriptText = ref('')
const textParseError = ref('')
const rawHex = ref('')
watch(() => props.open, open => {
  if (open && props.initialHex) {
    activeTab.value = 'raw'
    rawHex.value = props.initialHex
  }
})

// SortableJS drag-and-drop reordering (smooth animation, mouse + touch)
const stepListEl = ref<HTMLDivElement | null>(null)
let sortableInstance: Sortable | null = null

function destroySortable() {
  if (sortableInstance) {
    sortableInstance.destroy()
    sortableInstance = null
  }
}

watch(stepListEl, (el) => {
  destroySortable()
  if (!el) return
  sortableInstance = Sortable.create(el, {
    handle: '.script-drag-handle',
    animation: 150,
    easing: 'cubic-bezier(0.2, 0, 0, 1)',
    ghostClass: 'script-step-ghost',
    chosenClass: 'script-step-chosen',
    dragClass: 'script-step-drag',
    swapThreshold: 0.65,
    onEnd(evt) {
      const { oldIndex, newIndex, item, from } = evt
      if (oldIndex === undefined || newIndex === undefined || oldIndex === newIndex) return
      // Revert SortableJS's direct DOM move so Vue's keyed patch remains authoritative
      from.removeChild(item)
      from.insertBefore(item, from.children[oldIndex] ?? null)
      const next = [...steps.value]
      const [moved] = next.splice(oldIndex, 1)
      next.splice(newIndex, 0, moved)
      steps.value = next
      syncListToText()
    },
  })
})

onBeforeUnmount(destroySortable)

function uiStepToWasm(row: UiScriptStep, idx: number): { step?: ScriptStep; error?: string } {
  if (row.op === 'push_opcode') {
    return { step: { op: 'push_opcode', opcode: row.value } }
  }
  if (row.op === 'push_slice_hex') {
    return { step: { op: 'push_slice_hex', hex: row.value } }
  }
  if (row.op === 'push_slice_utf8') {
    return { step: { op: 'push_slice_utf8', text: row.value } }
  }
  const trimmed = row.value.trim()
  if (!/^[+-]?\d+$/.test(trimmed)) {
    return { error: `第 ${idx + 1} 条 push_int: 请输入有效十进制整数` }
  }
  const n = Number(trimmed)
  if (!Number.isSafeInteger(n)) {
    return { error: `第 ${idx + 1} 条 push_int: 整数超出安全范围` }
  }
  return { step: { op: 'push_int', value: n } }
}

function wasmStepsToUi(wasmSteps: ScriptStep[]): UiScriptStep[] {
  return wasmSteps.map((s) => {
    if (s.op === 'push_opcode') return { id: newId(), op: 'push_opcode', value: s.opcode }
    if (s.op === 'push_slice_hex') return { id: newId(), op: 'push_slice_hex', value: s.hex }
    if (s.op === 'push_slice_utf8') return { id: newId(), op: 'push_slice_utf8', value: s.text }
    return { id: newId(), op: 'push_int', value: String(s.value) }
  })
}

function formatUiStepsFallback(rows: UiScriptStep[]): string {
  const validSteps: ScriptStep[] = []
  let allValid = true
  for (let i = 0; i < rows.length; i++) {
    const conv = uiStepToWasm(rows[i], i)
    if (conv.step) {
      validSteps.push(conv.step)
    } else {
      allValid = false
      break
    }
  }
  if (allValid) {
    try {
      return formatScriptSteps(validSteps)
    } catch {
      // fall through
    }
  }
  return rows
    .map((r) => {
      if (r.op === 'push_opcode') return r.value.trim()
      if (r.op === 'push_slice_hex') {
        const clean = r.value.trim().replace(/^0x/i, '').replace(/\s+/g, '')
        return `<${clean}>`
      }
      if (r.op === 'push_slice_utf8') {
        const esc = r.value
          .replace(/\\/g, '\\\\')
          .replace(/"/g, '\\"')
          .replace(/\n/g, '\\n')
          .replace(/\r/g, '\\r')
          .replace(/\t/g, '\\t')
        return `"${esc}"`
      }
      return r.value.trim()
    })
    .join('\n')
}

function syncListToText() {
  scriptText.value = formatUiStepsFallback(steps.value)
  textParseError.value = ''
}

function onTextInput(next: string) {
  scriptText.value = next
  if (!next.trim()) {
    steps.value = []
    textParseError.value = ''
    return
  }
  try {
    const parsed = parseAndCompileScriptText(next, props.network)
    steps.value = wasmStepsToUi(parsed.steps)
    textParseError.value = ''
  } catch (e: unknown) {
    textParseError.value = String(e)
  }
}

function switchTab(next: ModalTab) {
  if (activeTab.value === next) return
  if (activeTab.value === 'text' && next === 'list') {
    if (textParseError.value) {
      emit('notify', '脚本源码存在语法错误，请修正后再切换到指令列表')
      return
    }
  }
  activeTab.value = next
}

function addStep(op: StepOp, initialValue = '') {
  const defaultVal =
    initialValue !== ''
      ? initialValue
      : op === 'push_opcode'
        ? 'OP_DUP'
        : op === 'push_int'
          ? '0'
          : ''
  steps.value = [...steps.value, { id: newId(), op, value: defaultVal }]
  syncListToText()
}

function insertPubkey(pubkeyHex: string) {
  if (activeTab.value === 'text') {
    const trimmed = scriptText.value.replace(/\s+$/, '')
    const next = trimmed ? `${trimmed}\n<${pubkeyHex}>` : `<${pubkeyHex}>`
    onTextInput(next)
  } else {
    addStep('push_slice_hex', pubkeyHex)
  }
}

function updateStepOp(idx: number, nextOp: StepOp) {
  steps.value = steps.value.map((s, i) => {
    if (i !== idx) return s
    if (s.op === nextOp) return s
    const nextVal =
      nextOp === 'push_opcode' ? 'OP_DUP' : nextOp === 'push_int' ? '0' : ''
    return { ...s, op: nextOp, value: nextVal }
  })
  syncListToText()
}

function updateStepValue(idx: number, value: string) {
  steps.value = steps.value.map((s, i) => (i === idx ? { ...s, value } : s))
  syncListToText()
}

function removeStep(idx: number) {
  steps.value = steps.value.filter((_, i) => i !== idx)
  syncListToText()
}

function clearBuilder() {
  steps.value = []
  scriptText.value = ''
  textParseError.value = ''
}

const builderResult = computed<{ data: BuiltScriptResult | null; error: string }>(() => {
  if (activeTab.value === 'text') {
    if (!scriptText.value.trim()) return { data: null, error: '' }
    if (textParseError.value) return { data: null, error: textParseError.value }
    try {
      const parsed = parseAndCompileScriptText(scriptText.value, props.network)
      return { data: parsed.built, error: '' }
    } catch (e: unknown) {
      return { data: null, error: String(e) }
    }
  }

  if (steps.value.length === 0) return { data: null, error: '' }
  const wasmSteps: ScriptStep[] = []
  for (let i = 0; i < steps.value.length; i++) {
    const conv = uiStepToWasm(steps.value[i], i)
    if (conv.error) return { data: null, error: conv.error }
    wasmSteps.push(conv.step!)
  }
  try {
    return { data: compileScriptSteps(wasmSteps, props.network), error: '' }
  } catch (e: unknown) {
    return { data: null, error: String(e) }
  }
})

const rawResult = computed<{ data: ScriptAddressResult | null; error: string }>(() => {
  const trimmed = rawHex.value.trim()
  if (!trimmed) return { data: null, error: '' }
  try {
    return { data: scriptToP2shP2wsh(trimmed, props.network), error: '' }
  } catch (e: unknown) {
    return { data: null, error: String(e) }
  }
})

interface UnifiedDisplay {
  scriptHex: string
  byteLen: number
  asm: string
  p2shAddress: string
  p2shScriptPubKey: string
  p2shExceeds520: boolean
  p2wshAddress: string
  p2wshScriptPubKey: string
  p2wshExceeds3600: boolean
}

const activeError = computed(() =>
  activeTab.value === 'raw' ? rawResult.value.error : builderResult.value.error,
)

const displayResult = computed<UnifiedDisplay | null>(() => {
  if (activeTab.value === 'raw') {
    const d = rawResult.value.data
    if (!d) return null
    return {
      scriptHex: rawHex.value.replace(/\s+/g, '').toLowerCase(),
      byteLen: d.byteLen,
      asm: d.asm,
      p2shAddress: d.p2shAddress,
      p2shScriptPubKey: d.p2shScriptPubKey,
      p2shExceeds520: d.p2shExceeds520,
      p2wshAddress: d.p2wshAddress,
      p2wshScriptPubKey: d.p2wshScriptPubKey,
      p2wshExceeds3600: d.p2wshExceeds3600,
    }
  }
  const d = builderResult.value.data
  if (!d || d.byteLen === 0 || !d.p2shAddress || !d.p2shScriptPubKey || !d.p2wshAddress || !d.p2wshScriptPubKey) {
    return null
  }
  return {
    scriptHex: d.scriptHex,
    byteLen: d.byteLen,
    asm: d.asm,
    p2shAddress: d.p2shAddress,
    p2shScriptPubKey: d.p2shScriptPubKey,
    p2shExceeds520: d.p2shExceeds520,
    p2wshAddress: d.p2wshAddress,
    p2wshScriptPubKey: d.p2wshScriptPubKey,
    p2wshExceeds3600: d.p2wshExceeds3600,
  }
})

function stepBytePreview(idx: number): string {
  const bytesHex = builderResult.value.data?.stepBytes[idx]
  if (!bytesHex) return ''
  return bytesHex
}

async function copyText(text: string, label: string) {
  await copyToClipboard(text)
  emit('notify', `已复制 ${label}`)
}

function useAddr(kind: 'P2SH' | 'P2WSH') {
  const d = displayResult.value
  if (!d) return
  if (kind === 'P2SH') {
    emit('useAddress', { address: d.p2shAddress, scriptPubKey: d.p2shScriptPubKey, kind })
  } else {
    emit('useAddress', { address: d.p2wshAddress, scriptPubKey: d.p2wshScriptPubKey, kind })
  }
  emit('close')
}
</script>

<template>
  <div v-if="open" class="modal-backdrop" @click.self="emit('close')">
    <div class="modal-card modal-card-wide">
      <div class="card-header">
        <h3 class="card-title">脚本构造与 P2SH / P2WSH 地址（{{ network }}）</h3>
        <button class="btn btn-sm" @click="emit('close')">关闭</button>
      </div>

      <div class="tabs">
        <button :class="{ active: activeTab === 'list' }" @click="switchTab('list')">
          指令列表
        </button>
        <button :class="{ active: activeTab === 'text' }" @click="switchTab('text')">
          脚本源码
        </button>
        <button :class="{ active: activeTab === 'raw' }" @click="switchTab('raw')">
          脚本 Hex
        </button>
      </div>

      <div class="modal-body">
        <!-- Tab 1: Strict Step-by-Step Builder -->
        <template v-if="activeTab === 'list'">
          <div class="row script-add-toolbar" style="justify-content: space-between">
            <div class="row script-add-grid">
              <button class="btn btn-sm btn-primary" @click="addStep('push_opcode')">
                + push_opcode
              </button>
              <button class="btn btn-sm" @click="addStep('push_slice_hex')">
                + push_slice (hex)
              </button>
              <button class="btn btn-sm" @click="addStep('push_slice_utf8')">
                + push_slice (UTF-8)
              </button>
              <button class="btn btn-sm" @click="addStep('push_int')">
                + push_int
              </button>
            </div>
            <button v-if="steps.length > 0" class="btn btn-sm" @click="clearBuilder">
              清空
            </button>
          </div>

          <div v-if="loadedPubkeys.length > 0" class="row">
            <span class="muted">快捷插入已加载公钥：</span>
            <button
              v-for="pk in loadedPubkeys"
              :key="pk.keyIndex"
              class="btn btn-sm mono"
              @click="insertPubkey(pk.compressedPubkeyHex)"
            >
              + Key #{{ pk.keyIndex + 1 }} ({{ pk.compressedPubkeyHex.slice(0, 8) }}…)
            </button>
          </div>

          <div v-if="steps.length === 0" class="muted" style="text-align: center; padding: 14px 8px">
            点击上方按钮添加指令，或切换到「脚本源码」/「脚本 Hex」。
          </div>

          <div v-else ref="stepListEl" class="script-step-list">
            <div
              v-for="(step, idx) in steps"
              :key="step.id"
              class="script-step-row"
            >
              <button
                type="button"
                class="script-drag-handle"
                title="拖动排序"
                aria-label="拖动排序"
              >
                <svg viewBox="0 0 16 16" width="13" height="13" fill="currentColor">
                  <circle cx="5.5" cy="3.5" r="1.25" />
                  <circle cx="10.5" cy="3.5" r="1.25" />
                  <circle cx="5.5" cy="8" r="1.25" />
                  <circle cx="10.5" cy="8" r="1.25" />
                  <circle cx="5.5" cy="12.5" r="1.25" />
                  <circle cx="10.5" cy="12.5" r="1.25" />
                </svg>
                <span class="script-step-idx">#{{ idx + 1 }}</span>
              </button>

              <select
                class="select input-sm mono"
                :value="step.op"
                @change="updateStepOp(idx, ($event.target as HTMLSelectElement).value as StepOp)"
              >
                <option value="push_opcode">push_opcode</option>
                <option value="push_slice_hex">push_slice (hex)</option>
                <option value="push_slice_utf8">push_slice (UTF-8)</option>
                <option value="push_int">push_int</option>
              </select>

              <OpcodeInput
                v-if="step.op === 'push_opcode'"
                class="script-step-val"
                :model-value="step.value"
                :opcodes="opcodes"
                @update:model-value="updateStepValue(idx, $event)"
              />
              <input
                v-else
                class="input input-sm mono script-step-val"
                :value="step.value"
                @input="updateStepValue(idx, ($event.target as HTMLInputElement).value)"
              />

              <div class="script-step-meta">
                <span
                  v-if="stepBytePreview(idx)"
                  class="script-step-bytes"
                  :title="`${stepBytePreview(idx).length / 2} B: ${stepBytePreview(idx)}`"
                >
                  {{ stepBytePreview(idx) }}
                </span>
                <IconBtn
                  title="删除"
                  danger
                  @click="removeStep(idx)"
                >
                  <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <line x1="18" y1="6" x2="6" y2="18" />
                    <line x1="6" y1="6" x2="18" y2="18" />
                  </svg>
                </IconBtn>
              </div>
            </div>
          </div>
        </template>

        <!-- Tab 2: Synchronized Unambiguous Text Mode -->
        <template v-else-if="activeTab === 'text'">
          <div class="field">
            <div class="field-label">
              <span>脚本源码</span>
              <button v-if="scriptText.trim()" class="btn btn-sm" @click="clearBuilder">
                清空
              </button>
            </div>
            <div class="syntax-legend">
              <span><code class="syntax-chip">OP_DUP</code> 操作码</span>
              <span><code class="syntax-chip">&lt;hex&gt;</code> / <code class="syntax-chip">0x..</code> 字节</span>
              <span><code class="syntax-chip">"abc"</code> UTF-8</span>
              <span><code class="syntax-chip">144</code> 整数</span>
              <span><code class="syntax-chip">#</code> 注释</span>
            </div>
            <textarea
              class="textarea mono"
              rows="7"
              :value="scriptText"
              @input="onTextInput(($event.target as HTMLTextAreaElement).value)"
            />
          </div>

          <div v-if="loadedPubkeys.length > 0" class="row">
            <span class="muted">快捷插入已加载公钥：</span>
            <button
              v-for="pk in loadedPubkeys"
              :key="pk.keyIndex"
              class="btn btn-sm mono"
              @click="insertPubkey(pk.compressedPubkeyHex)"
            >
              + Key #{{ pk.keyIndex + 1 }} ({{ pk.compressedPubkeyHex.slice(0, 8) }}…)
            </button>
          </div>
        </template>

        <!-- Tab 3: Original Direct Script Hex Input -->
        <template v-else>
          <div class="field">
            <div class="field-label">
              <span class="label-inline">
                <span>脚本 Hex（Redeem / Witness Script）</span>
                <IconBtn
                  v-if="rawHex.trim()"
                  title="查看脚本详情"
                  @click="emit('inspect', { title: 'Redeem / Witness Script', hex: rawHex })"
                />
              </span>
              <span v-if="displayResult" class="muted mono">
                {{ displayResult.byteLen }} B
              </span>
            </div>
            <textarea v-model="rawHex" class="textarea mono" rows="4" />
          </div>
        </template>

        <div v-if="activeError" class="alert alert-danger">
          {{ activeError }}
        </div>

        <!-- Unified Output: Compiled Hex + ASM + P2SH / P2WSH -->
        <template v-if="displayResult">
          <div v-if="activeTab !== 'raw'" class="field">
            <div class="field-label">
              <span class="label-inline">
                <span>编译结果 Hex（{{ displayResult.byteLen }} B）</span>
                <IconBtn
                  title="查看脚本详情"
                  @click="
                    emit('inspect', {
                      title: '构造的脚本',
                      hex: displayResult.scriptHex,
                    })
                  "
                />
              </span>
              <button
                class="btn btn-sm"
                @click="copyText(displayResult.scriptHex, '脚本 Hex')"
              >
                复制 Hex
              </button>
            </div>
            <div class="code-box">{{ displayResult.scriptHex }}</div>
          </div>

          <div class="field">
            <div class="field-label">脚本反汇编 (ASM)</div>
            <div class="code-box">{{ displayResult.asm || '(empty)' }}</div>
          </div>

          <!-- P2SH -->
          <div class="item-card">
            <div class="item-head">
              <div class="row">
                <span class="badge badge-blue">P2SH</span>
                <span class="muted">HASH160</span>
              </div>
              <div class="row">
                <button
                  class="btn btn-sm"
                  @click="copyText(displayResult.p2shAddress, 'P2SH 地址')"
                >
                  复制地址
                </button>
                <button class="btn btn-sm btn-primary" @click="useAddr('P2SH')">
                  填入输出
                </button>
              </div>
            </div>

            <div class="addr-out mono" style="word-break: break-all">
              {{ displayResult.p2shAddress }}
            </div>

            <div class="row" style="justify-content: space-between; gap: 6px">
              <span class="muted mono" style="font-size: 12.5px; word-break: break-all">
                {{ displayResult.p2shScriptPubKey }}
              </span>
              <div class="row" style="gap: 4px; flex-shrink: 0">
                <IconBtn
                  title="查看 P2SH scriptPubKey"
                  @click="
                    emit('inspect', {
                      title: 'P2SH scriptPubKey',
                      hex: displayResult!.p2shScriptPubKey,
                    })
                  "
                />
                <button
                  class="btn btn-sm"
                  @click="copyText(displayResult.p2shScriptPubKey, 'P2SH scriptPubKey')"
                >
                  复制
                </button>
              </div>
            </div>

            <div v-if="displayResult.p2shExceeds520" class="alert alert-warning">
              脚本长度 {{ displayResult.byteLen }} B 超过 P2SH 520 B 共识上限，链上无法花费。
            </div>
          </div>

          <!-- P2WSH -->
          <div class="item-card">
            <div class="item-head">
              <div class="row">
                <span class="badge badge-blue">P2WSH</span>
                <span class="muted">SHA256</span>
              </div>
              <div class="row">
                <button
                  class="btn btn-sm"
                  @click="copyText(displayResult.p2wshAddress, 'P2WSH 地址')"
                >
                  复制地址
                </button>
                <button class="btn btn-sm btn-primary" @click="useAddr('P2WSH')">
                  填入输出
                </button>
              </div>
            </div>

            <div class="addr-out mono" style="word-break: break-all">
              {{ displayResult.p2wshAddress }}
            </div>

            <div class="row" style="justify-content: space-between; gap: 6px">
              <span class="muted mono" style="font-size: 12.5px; word-break: break-all">
                {{ displayResult.p2wshScriptPubKey }}
              </span>
              <div class="row" style="gap: 4px; flex-shrink: 0">
                <IconBtn
                  title="查看 P2WSH scriptPubKey"
                  @click="
                    emit('inspect', {
                      title: 'P2WSH scriptPubKey',
                      hex: displayResult!.p2wshScriptPubKey,
                    })
                  "
                />
                <button
                  class="btn btn-sm"
                  @click="copyText(displayResult.p2wshScriptPubKey, 'P2WSH scriptPubKey')"
                >
                  复制
                </button>
              </div>
            </div>

            <div v-if="displayResult.p2wshExceeds3600" class="alert alert-warning">
              脚本长度 {{ displayResult.byteLen }} B 超过 P2WSH 3600 B 标准限制。
            </div>
          </div>
        </template>
      </div>
    </div>
  </div>
</template>
