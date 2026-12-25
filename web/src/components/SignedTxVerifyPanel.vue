<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { DecodedTx, NetworkId, TxJson } from '../types'
import { applySigPatchToTxJson, decodeRawTxHex } from '../wasmClient'
import { broadcastTxHex, explorerTxUrl } from '../mempoolApi'
import { copyToClipboard, downloadTextFile, formatBtc, formatSats, shortHex } from '../utils/format'
import IconBtn from './IconBtn.vue'

const props = defineProps<{
  modelValue: string
  network: NetworkId
  apiBaseUrl: string
  draftTxJson: TxJson | null
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', v: string): void
  (e: 'inspect', payload: { title: string; hex: string }): void
  (e: 'loadPartialJson', txJson: TxJson): void
  (e: 'notify', msg: string): void
}>()

const broadcasting = ref(false)
const broadcastTxid = ref('')
const broadcastError = ref('')
const patchError = ref('')

const isSigPatchInput = computed(() => /^BTCP1:/i.test(props.modelValue.trim()))

watch(
  () => props.modelValue,
  () => {
    broadcastTxid.value = ''
    broadcastError.value = ''
    patchError.value = ''
  },
)

function onApplySigPatch() {
  patchError.value = ''
  if (!props.draftTxJson) {
    patchError.value = '请先在左侧载入或构造对应的未签名交易草稿'
    return
  }
  try {
    const res = applySigPatchToTxJson(props.draftTxJson, props.modelValue.trim(), props.network)
    emit('loadPartialJson', res.txJson)
    if (res.complete && res.signedHex) {
      emit('update:modelValue', res.signedHex)
      emit('notify', `已合并 ${res.appliedEntries} 条签名，全部签满，已生成可广播交易！`)
    } else {
      emit('update:modelValue', '')
      const rem = Math.max(res.remainingSlots, res.remainingInputs)
      emit('notify', `已合并 ${res.appliedEntries} 条签名，草稿已更新（还剩 ${rem} 处待签）`)
    }
  } catch (e: unknown) {
    patchError.value = String(e)
  }
}

const decodeResult = computed<{ decoded: DecodedTx | null; error: string }>(() => {
  const hex = props.modelValue.trim()
  if (!hex || isSigPatchInput.value) return { decoded: null, error: '' }
  try {
    const res = decodeRawTxHex(hex, props.network)
    return { decoded: res.decoded, error: '' }
  } catch (e: unknown) {
    return { decoded: null, error: String(e) }
  }
})

const feeAudit = computed<{
  matchedDraft: boolean
  outputsDiffer: boolean
  actualFee: number | null
  actualFeeRate: number | null
}>(() => {
  const dec = decodeResult.value.decoded
  const draft = props.draftTxJson
  if (!dec || !draft || dec.inputs.length !== draft.in.length) {
    return { matchedDraft: false, outputsDiffer: false, actualFee: null, actualFeeRate: null }
  }
  let totalIn = 0
  for (let i = 0; i < dec.inputs.length; i++) {
    const di = dec.inputs[i]
    const ji = draft.in[i]
    if (
      di.txid.toLowerCase() !== ji.outpointTxId.trim().toLowerCase() ||
      di.vout !== ji.outpointIndex
    ) {
      return { matchedDraft: false, outputsDiffer: false, actualFee: null, actualFeeRate: null }
    }
    if (ji.prevAmount === undefined) {
      return { matchedDraft: true, outputsDiffer: false, actualFee: null, actualFeeRate: null }
    }
    totalIn += ji.prevAmount
  }

  let outputsDiffer = dec.outputs.length !== draft.out.length
  if (!outputsDiffer) {
    for (let i = 0; i < dec.outputs.length; i++) {
      if (
        dec.outputs[i].amount !== draft.out[i].amount ||
        dec.outputs[i].scriptPubKey.toLowerCase() !== draft.out[i].scriptPubKey.toLowerCase()
      ) {
        outputsDiffer = true
        break
      }
    }
  }

  const actualFee = totalIn - dec.totalOut
  const actualFeeRate = dec.vsize > 0 ? actualFee / dec.vsize : 0
  return { matchedDraft: true, outputsDiffer, actualFee, actualFeeRate }
})

const unsignedInputsCount = computed(() => {
  const dec = decodeResult.value.decoded
  if (!dec) return 0
  return dec.inputs.filter((i) => !i.hasSignatureData).length
})

async function onCopyHex() {
  const clean = props.modelValue.replace(/\s+/g, '')
  if (!clean) return
  await copyToClipboard(clean)
  emit('notify', '已复制交易 Hex')
}

function onDownloadHex() {
  const clean = props.modelValue.replace(/\s+/g, '')
  if (!clean) return
  const prefix = decodeResult.value.decoded?.txid.slice(0, 10) || 'signed'
  downloadTextFile(`tx-${prefix}.hex`, clean + '\n', 'text/plain')
}

async function onBroadcast() {
  const clean = props.modelValue.replace(/\s+/g, '')
  if (!clean || !decodeResult.value.decoded) return
  if (props.network === 'mainnet') {
    const ok = window.confirm(
      `确认向 mainnet 广播该交易？\n\nTXID: ${decodeResult.value.decoded.txid}\n总输出: ${formatBtc(decodeResult.value.decoded.totalOut)}`,
    )
    if (!ok) return
  }

  broadcasting.value = true
  broadcastError.value = ''
  broadcastTxid.value = ''
  try {
    const txid = await broadcastTxHex(props.apiBaseUrl, clean)
    broadcastTxid.value = txid
    emit('notify', '交易广播成功')
  } catch (e: unknown) {
    broadcastError.value = String(e)
  } finally {
    broadcasting.value = false
  }
}
</script>

<template>
  <section class="card">
    <div class="card-header">
      <h2 class="card-title">回填核对与广播</h2>
      <div class="row" style="gap: 6px">
        <button v-if="modelValue.trim()" class="btn btn-sm" @click="onCopyHex">复制 Hex</button>
        <button v-if="modelValue.trim()" class="btn btn-sm" @click="onDownloadHex">下载 .hex</button>
        <button v-if="modelValue.trim()" class="btn btn-sm" @click="emit('update:modelValue', '')">
          清空
        </button>
      </div>
    </div>

    <div class="card-body">
      <div class="field">
        <label class="field-label">已签名交易 Hex 或签名补丁 (BTCP1:...)</label>
        <textarea
          class="textarea mono"
          rows="4"
          :value="modelValue"
          @input="emit('update:modelValue', ($event.target as HTMLTextAreaElement).value)"
        />
      </div>

      <div v-if="isSigPatchInput" class="mini-row" style="background: var(--surface-subtle); gap: 8px">
        <div class="row" style="justify-content: space-between">
          <strong>检测到轻量签名补丁 (BTCP1)</strong>
          <span class="badge badge-blue">支持并行/轮流合并</span>
        </div>
        <button
          class="btn btn-primary"
          style="width: 100%"
          :disabled="!draftTxJson"
          @click="onApplySigPatch"
        >
          {{ draftTxJson ? '合并签名补丁到当前草稿' : '请先构造或导入未签名草稿' }}
        </button>
        <div v-if="patchError" class="alert alert-danger">
          合并失败：{{ patchError }}
        </div>
      </div>

      <div v-if="decodeResult.error" class="alert alert-danger">
        解码失败：{{ decodeResult.error }}
      </div>

      <template v-if="decodeResult.decoded">
        <div v-if="unsignedInputsCount > 0" class="alert alert-warning">
          有 {{ unsignedInputsCount }} 条输入不含 scriptSig / witness 数据。
        </div>
        <div v-if="feeAudit.outputsDiffer" class="alert alert-warning">
          解码出的输出与当前草稿不完全一致，请逐条核对。
        </div>

        <div class="kv-box">
          <div class="kv-row">
            <span class="kv-key">TXID</span>
            <span class="kv-val kv-val-hash"><strong>{{ decodeResult.decoded.txid }}</strong></span>
          </div>
          <div class="kv-row">
            <span class="kv-key">{{ feeAudit.actualFee !== null ? '输出/矿工费' : '总输出' }}</span>
            <span class="kv-val">
              <strong>{{ formatSats(decodeResult.decoded.totalOut) }}</strong>
              <template v-if="feeAudit.actualFee !== null">
                · Fee {{ formatSats(feeAudit.actualFee) }} ({{ feeAudit.actualFeeRate!.toFixed(2) }} sat/vB)
              </template>
              <template v-else> · {{ formatBtc(decodeResult.decoded.totalOut) }}</template>
            </span>
          </div>
          <div class="kv-row">
            <span class="kv-key">大小</span>
            <span class="kv-val">
              <strong>{{ decodeResult.decoded.vsize }} vB</strong>
              · {{ decodeResult.decoded.size }} B (Base {{ decodeResult.decoded.baseSize }} + Wit {{ decodeResult.decoded.witnessSize }}) · {{ decodeResult.decoded.weight }} WU
              · {{ decodeResult.decoded.isSegwit ? 'SegWit' : 'Legacy' }}
            </span>
          </div>
        </div>

        <!-- Decoded inputs -->
        <div class="mini-list">
          <div class="field-label">解码输入 ({{ decodeResult.decoded.inputs.length }})</div>
          <div v-for="inp in decodeResult.decoded.inputs" :key="inp.index" class="mini-row">
            <div class="row" style="justify-content: space-between">
              <span class="mono">#{{ inp.index }} {{ shortHex(inp.txid, 12, 8) }}:{{ inp.vout }}</span>
              <span class="row" style="gap: 4px">
                <span v-if="inp.rbf" class="badge badge-blue">RBF</span>
                <span class="badge" :class="inp.hasSignatureData ? 'badge-green' : 'badge-amber'">
                  {{ inp.witness.length > 0 ? `witness×${inp.witness.length}` : inp.scriptSig ? 'scriptSig' : '无签名' }}
                </span>
                <IconBtn
                  v-if="inp.scriptSig"
                  title="查看 scriptSig 脚本"
                  @click="emit('inspect', { title: `已解码 Input #${inp.index} scriptSig`, hex: inp.scriptSig })"
                />
              </span>
            </div>
            <div v-if="inp.witness.length > 0" class="row" style="gap: 6px">
              <span v-for="(w, wi) in inp.witness" :key="wi" class="label-inline muted" style="font-size: 12.5px">
                <span class="mono">w[{{ wi }}]</span>
                <IconBtn
                  :title="`查看 witness[${wi}]`"
                  @click="emit('inspect', { title: `已解码 Input #${inp.index} witness[${wi}]`, hex: w })"
                />
              </span>
            </div>
          </div>
        </div>

        <!-- Decoded outputs -->
        <div class="mini-list">
          <div class="field-label">解码输出 ({{ decodeResult.decoded.outputs.length }})</div>
          <div v-for="out in decodeResult.decoded.outputs" :key="out.index" class="mini-row">
            <div class="row" style="justify-content: space-between">
              <span class="row" style="gap: 6px">
                <strong>#{{ out.index }}</strong>
                <span class="badge badge-blue">{{ out.scriptKindName }}</span>
                <IconBtn
                  title="查看 scriptPubKey 脚本"
                  @click="
                    emit('inspect', {
                      title: `已解码 Output #${out.index} scriptPubKey`,
                      hex: out.scriptPubKey,
                    })
                  "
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
            <div v-else class="muted mono" style="font-size: 12.5px">{{ out.asm || out.scriptPubKey }}</div>
          </div>
        </div>

        <button
          class="btn btn-success"
          style="width: 100%"
          :disabled="broadcasting"
          @click="onBroadcast"
        >
          {{ broadcasting ? '广播中...' : `一键广播到 ${network}` }}
        </button>

        <div v-if="broadcastError" class="alert alert-danger">
          广播失败：{{ broadcastError }}
        </div>
        <div v-if="broadcastTxid" class="alert alert-success">
          <strong>广播成功</strong>
          <a
            :href="explorerTxUrl(network, broadcastTxid)"
            target="_blank"
            rel="noopener noreferrer"
            class="mono"
            style="color: inherit; text-decoration: underline"
          >
            {{ broadcastTxid }}
          </a>
        </div>
      </template>
    </div>
  </section>
</template>
