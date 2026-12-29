<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import Sortable from 'sortablejs'
import type { EstimateReport, UiInput, UiOutput } from '../types'
import {
  defaultSighashForKind,
  formatBtc,
  formatSats,
  shortHex,
  sighashShortName,
} from '../utils/format'
import IconBtn from './IconBtn.vue'

const props = defineProps<{
  report: EstimateReport | null
  inputs: UiInput[]
  outputs: UiOutput[]
  targetFeeRate: string
  blockingErrors: string[]
  warnings: string[]
}>()

const emit = defineEmits<{
  (e: 'update:targetFeeRate', v: string): void
  (e: 'reorder', list: 'inputs' | 'outputs', from: number, to: number): void
  (e: 'inspect', payload: { title: string; hex: string }): void
  (e: 'applyFeeToOutput', outputId: string): void
  (e: 'setChangeOutput', outputId: string): void
}>()

function sortableList(list: 'inputs' | 'outputs') {
  const container = ref<HTMLDivElement | null>(null)
  watch(container, (el, _, cleanup) => {
    if (!el) return
    const sortable = Sortable.create(el, {
      handle: '.tx-grip', animation: 150, ghostClass: 'script-step-ghost',
      onEnd({ oldIndex, newIndex, item, from }) {
        if (oldIndex === undefined || newIndex === undefined || oldIndex === newIndex) return
        // Restore the DOM before Vue applies the move or the user cancels.
        item.remove()
        from.insertBefore(item, from.children[oldIndex] ?? null)
        emit('reorder', list, oldIndex, newIndex)
      },
    })
    cleanup(() => sortable.destroy())
  })
  return container
}
const inputRows = sortableList('inputs')
const outputRows = sortableList('outputs')

const changeOutputIndex = computed(() => props.outputs.findIndex((o) => o.isChange))

const adjustableOutput = computed(() => {
  // Prefer existing non-P2A change output; otherwise last non-OP_RETURN, non-P2A output
  const excludeFromChange = (idx: number, o: UiOutput): boolean => {
    const kind = props.report?.outputs[idx]?.kind
    if (o.mode === 'op_return' || kind === 'P2A' || kind === 'OPRETURN') return true
    const script = o.scriptPubKey.replace(/\s+/g, '').toLowerCase()
    return script === '51024e73' || script.startsWith('6a')
  }
  const chIdx = props.outputs.findIndex((o) => o.isChange)
  if (chIdx >= 0 && !excludeFromChange(chIdx, props.outputs[chIdx])) return props.outputs[chIdx]
  for (let i = props.outputs.length - 1; i >= 0; i--) {
    const o = props.outputs[i]
    if (!excludeFromChange(i, o)) return o
  }
  return null
})

const adjustableOutputIndex = computed(() => {
  const o = adjustableOutput.value
  return o ? props.outputs.findIndex((x) => x.id === o.id) : -1
})

const targetFeeSat = computed<number | null>(() => {
  if (!props.report) return null
  const rate = Number(props.targetFeeRate)
  if (!Number.isFinite(rate) || rate < 0) return null
  return Math.ceil(props.report.estimate.vsize * rate)
})

const feeDeltaSat = computed<number | null>(() => {
  if (targetFeeSat.value === null || !props.report || props.report.estimate.fee === null) return null
  return props.report.estimate.fee - targetFeeSat.value
})
</script>

<template>
  <section class="card">
    <div class="card-header">
      <h2 class="card-title">交易概览</h2>
      <span v-if="report" class="badge">
        {{ report.estimate.isSegwit ? 'SegWit' : 'Legacy' }}
      </span>
    </div>

    <div class="card-body">
      <template v-if="report">
        <!-- Inputs overview (address form) -->
        <div class="mini-list">
          <div class="field-label">
            <span>输入 ({{ report.inputs.length }})</span>
            <span class="mono">
              {{ formatSats(report.estimate.totalIn) }}
              <template v-if="report.estimate.allInputsHaveAmount">
                ({{ formatBtc(report.estimate.totalIn) }})
              </template>
            </span>
          </div>
          <div v-if="report.inputs.length === 0" class="muted">暂无输入</div>
          <div ref="inputRows" class="mini-list tx-inputs">
            <div v-for="inp in report.inputs" :key="inputs[inp.index].id" class="mini-row">
              <div class="row" style="justify-content: space-between">
                <span class="row" style="gap: 6px">
                  <button v-if="inputs.length > 1" class="script-drag-handle tx-grip"
                    :aria-label="`移动输入 #${inp.index}`" title="拖动排序，或按上下箭头"
                    @keydown.up.prevent="emit('reorder', 'inputs', inp.index, inp.index - 1)"
                    @keydown.down.prevent="emit('reorder', 'inputs', inp.index, inp.index + 1)">⠿</button>
                  <strong>#{{ inp.index }}</strong>
                  <span v-if="inp.passthrough" class="badge">透传</span>
                  <span v-else-if="inp.kindName" class="badge badge-blue">{{ inp.kindName }}</span>
                  <span v-if="inp.templateSlots > 0" class="badge badge-green">
                    @sig×{{ inp.templateSlots }}
                  </span>
                  <span
                    v-for="shCode in inp.nonAllSighashes"
                    :key="shCode"
                    class="badge badge-amber"
                  >
                    {{ sighashShortName(shCode) }}
                  </span>
                  <span
                    v-if="
                      !inp.passthrough &&
                      inp.templateSlots === 0 &&
                      inp.nonAllSighashes.length === 0 &&
                      inp.sighash !== null &&
                      inp.sighash !== defaultSighashForKind(inp.kind)
                    "
                    class="badge badge-amber"
                  >
                    {{ sighashShortName(inp.sighash) }}
                  </span>
                  <IconBtn
                    v-if="inp.scriptPubKey"
                    title="查看 prevScriptPubKey 脚本"
                    @click="emit('inspect', { title: `Input #${inp.index} prevScriptPubKey`, hex: inp.scriptPubKey! })"
                  />
                </span>
                <strong class="mono">
                  {{ inp.amount !== null ? formatSats(inp.amount) : '?' }}
                </strong>
              </div>
              <div v-if="inp.address" class="addr-in mono">{{ inp.address }}</div>
              <div v-else class="muted mono" style="font-size: 12.5px">
                {{ shortHex(inp.outpoint, 14, 10) }}
              </div>
            </div>
          </div>
        </div>

        <!-- Outputs overview -->
        <div class="mini-list">
          <div class="field-label">
            <span>输出 ({{ report.outputs.length }})</span>
            <span class="mono">
              {{ formatSats(report.estimate.totalOut) }} ({{ formatBtc(report.estimate.totalOut) }})
            </span>
          </div>
          <div v-if="report.outputs.length === 0" class="muted">暂无输出</div>
          <div ref="outputRows" class="mini-list tx-outputs">
            <div v-for="out in report.outputs" :key="outputs[out.index].id" class="mini-row">
              <div class="row" style="justify-content: space-between">
                <span class="row" style="gap: 6px">
                  <button v-if="outputs.length > 1" class="script-drag-handle tx-grip"
                    :aria-label="`移动输出 #${out.index}`" title="拖动排序，或按上下箭头"
                    @keydown.up.prevent="emit('reorder', 'outputs', out.index, out.index - 1)"
                    @keydown.down.prevent="emit('reorder', 'outputs', out.index, out.index + 1)">⠿</button>
                  <strong>#{{ out.index }}</strong>
                  <span class="badge badge-blue">{{ out.kindName }}</span>
                  <span v-if="outputs[out.index]?.isChange" class="badge badge-green">找零</span>
                  <span v-if="out.isDust" class="badge badge-amber">Dust</span>
                  <IconBtn
                    v-if="out.scriptPubKey"
                    title="查看 scriptPubKey 脚本"
                    @click="emit('inspect', { title: `Output #${out.index} scriptPubKey`, hex: out.scriptPubKey })"
                  />
                </span>
                <strong class="mono">{{ formatSats(out.amount) }}</strong>
              </div>
              <div v-if="out.address" class="addr-out mono">{{ out.address }}</div>
              <div v-else-if="out.opReturnUtf8 !== null" class="addr-out mono">
                OP_RETURN "{{ out.opReturnUtf8 }}"
              </div>
              <div v-else-if="out.opReturnHex !== null" class="addr-out mono">
                OP_RETURN 0x{{ out.opReturnHex }}
              </div>
              <div v-else class="muted mono" style="font-size: 12.5px">
                {{ shortHex(out.scriptPubKey, 18, 12) }}
              </div>
            </div>
          </div>
        </div>

        <!-- Compact Fee & Size Summary -->
        <div class="kv-box">
          <div class="kv-row">
            <span class="kv-key">矿工费</span>
            <span class="kv-val">
              <template v-if="report.estimate.fee !== null && report.estimate.feeRateSatVb !== null">
                <strong>{{ formatSats(report.estimate.fee) }}</strong>
                · {{ report.estimate.feeRateSatVb.toFixed(2) }} sat/vB · {{ formatBtc(report.estimate.fee) }}
              </template>
              <template v-else>未知</template>
            </span>
          </div>
          <div class="kv-row">
            <span class="kv-key">预估大小</span>
            <span class="kv-val">
              <strong>{{ report.estimate.vsize }} vB</strong>
              · {{ report.estimate.totalSize }} B (Base {{ report.estimate.baseSize }} + Wit {{ report.estimate.witnessSize }}) · {{ report.estimate.weight }} WU
            </span>
          </div>
        </div>

        <!-- Manual Fee Rate & Change Helper -->
        <div class="item-card" style="background: #ffffff; gap: 8px">
          <div class="field-label">
            <span>费率试算与快捷调费 (sat/vB)</span>
          </div>
          <div class="row">
            <input
              class="input input-sm mono"
              style="width: 96px"
              inputmode="decimal"
              :value="targetFeeRate"
              @input="emit('update:targetFeeRate', ($event.target as HTMLInputElement).value)"
            />
            <span v-if="targetFeeSat !== null" class="muted" style="font-size: 13px">
              × {{ report.estimate.vsize }} vB ≈ <strong class="mono">{{ formatSats(targetFeeSat) }}</strong>
              <template v-if="feeDeltaSat !== null && changeOutputIndex < 0">
                （{{ feeDeltaSat >= 0 ? `多给 ${formatSats(feeDeltaSat)}` : `还差 ${formatSats(-feeDeltaSat)}` }}）
              </template>
            </span>
          </div>

          <div v-if="changeOutputIndex >= 0" class="muted" style="color: var(--success)">
            Output #{{ changeOutputIndex }} 已设为找零，金额会随上述费率自动增减。
          </div>
          <div v-else-if="adjustableOutput" class="row fee-actions">
            <button
              class="btn btn-sm btn-primary"
              @click="emit('applyFeeToOutput', adjustableOutput.id)"
            >
              按此费率重算 Output #{{ adjustableOutputIndex }} 金额
            </button>
            <button class="btn btn-sm" @click="emit('setChangeOutput', adjustableOutput.id)">
              将 Output #{{ adjustableOutputIndex }} 设为自动找零
            </button>
          </div>
        </div>
      </template>

      <div v-else class="muted">请先添加输入和输出。</div>

      <div v-if="blockingErrors.length > 0" class="alert alert-danger">
        <strong>请先修正：</strong>
        <div v-for="(err, i) in blockingErrors" :key="i">• {{ err }}</div>
      </div>

      <div v-if="warnings.length > 0" class="alert alert-warning">
        <strong>提醒：</strong>
        <div v-for="(w, i) in warnings" :key="i">• {{ w }}</div>
      </div>
    </div>
  </section>
</template>
