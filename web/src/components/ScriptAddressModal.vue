<script setup lang="ts">
import { computed, ref } from 'vue'
import type { NetworkId, ScriptAddressResult } from '../types'
import { scriptToP2shP2wsh } from '../wasmClient'
import { copyToClipboard } from '../utils/format'
import IconBtn from './IconBtn.vue'

const props = defineProps<{
  open: boolean
  network: NetworkId
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'useAddress', payload: { address: string; scriptPubKey: string; kind: 'P2SH' | 'P2WSH' }): void
  (e: 'inspect', payload: { title: string; hex: string }): void
  (e: 'notify', msg: string): void
}>()

const scriptHex = ref('')

const computedResult = computed<{ data: ScriptAddressResult | null; error: string }>(() => {
  const trimmed = scriptHex.value.trim()
  if (!trimmed) return { data: null, error: '' }
  try {
    return { data: scriptToP2shP2wsh(trimmed, props.network), error: '' }
  } catch (e: unknown) {
    return { data: null, error: String(e) }
  }
})

async function copyText(text: string, label: string) {
  await copyToClipboard(text)
  emit('notify', `已复制 ${label}`)
}

function useAddr(kind: 'P2SH' | 'P2WSH') {
  const d = computedResult.value.data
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
    <div class="modal-card">
      <div class="card-header">
        <h3 class="card-title">脚本生成 P2SH / P2WSH 地址（{{ network }}）</h3>
        <button class="btn btn-sm" @click="emit('close')">关闭</button>
      </div>

      <div class="modal-body">
        <div class="field">
          <label class="field-label">
            <span class="label-inline">
              <span>脚本 Hex（Redeem / Witness Script）</span>
              <IconBtn
                v-if="scriptHex.trim()"
                title="查看脚本详情"
                @click="emit('inspect', { title: 'Redeem / Witness Script', hex: scriptHex })"
              />
            </span>
            <span v-if="computedResult.data" class="muted mono">
              {{ computedResult.data.byteLen }} B
            </span>
          </label>
          <textarea v-model="scriptHex" class="textarea mono" rows="4" />
        </div>

        <div v-if="computedResult.error" class="alert alert-danger">
          {{ computedResult.error }}
        </div>

        <template v-if="computedResult.data">
          <div class="field">
            <label class="field-label">脚本反汇编 (ASM)</label>
            <div class="code-box">{{ computedResult.data.asm || '(empty)' }}</div>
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
                  @click="copyText(computedResult.data.p2shAddress, 'P2SH 地址')"
                >
                  复制地址
                </button>
                <button class="btn btn-sm btn-primary" @click="useAddr('P2SH')">
                  填入输出
                </button>
              </div>
            </div>

            <div class="addr-out mono" style="word-break: break-all">
              {{ computedResult.data.p2shAddress }}
            </div>

            <div class="row" style="justify-content: space-between; gap: 6px">
              <span class="muted mono" style="font-size: 12.5px; word-break: break-all">
                {{ computedResult.data.p2shScriptPubKey }}
              </span>
              <div class="row" style="gap: 4px; flex-shrink: 0">
                <IconBtn
                  title="查看 P2SH scriptPubKey"
                  @click="
                    emit('inspect', {
                      title: 'P2SH scriptPubKey',
                      hex: computedResult.data!.p2shScriptPubKey,
                    })
                  "
                />
                <button
                  class="btn btn-sm"
                  @click="copyText(computedResult.data.p2shScriptPubKey, 'P2SH scriptPubKey')"
                >
                  复制
                </button>
              </div>
            </div>

            <div v-if="computedResult.data.p2shExceeds520" class="alert alert-warning">
              脚本长度 {{ computedResult.data.byteLen }} B 超过 P2SH 520 B 共识上限，链上无法花费。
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
                  @click="copyText(computedResult.data.p2wshAddress, 'P2WSH 地址')"
                >
                  复制地址
                </button>
                <button class="btn btn-sm btn-primary" @click="useAddr('P2WSH')">
                  填入输出
                </button>
              </div>
            </div>

            <div class="addr-out mono" style="word-break: break-all">
              {{ computedResult.data.p2wshAddress }}
            </div>

            <div class="row" style="justify-content: space-between; gap: 6px">
              <span class="muted mono" style="font-size: 12.5px; word-break: break-all">
                {{ computedResult.data.p2wshScriptPubKey }}
              </span>
              <div class="row" style="gap: 4px; flex-shrink: 0">
                <IconBtn
                  title="查看 P2WSH scriptPubKey"
                  @click="
                    emit('inspect', {
                      title: 'P2WSH scriptPubKey',
                      hex: computedResult.data!.p2wshScriptPubKey,
                    })
                  "
                />
                <button
                  class="btn btn-sm"
                  @click="copyText(computedResult.data.p2wshScriptPubKey, 'P2WSH scriptPubKey')"
                >
                  复制
                </button>
              </div>
            </div>

            <div v-if="computedResult.data.p2wshExceeds3600" class="alert alert-warning">
              脚本长度 {{ computedResult.data.byteLen }} B 超过 P2WSH 3600 B 标准限制。
            </div>
          </div>
        </template>
      </div>
    </div>
  </div>
</template>
