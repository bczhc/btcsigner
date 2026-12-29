<script setup lang="ts">
import type { NetworkId, OpReturnEncoding, OutputMode, ScriptKind, UiOutput } from '../types'
import {
  addressToScript,
  buildOpReturnHex,
  buildOpReturnUtf8,
  inspectScriptHex,
} from '../wasmClient'
import { evalSatExpression, formatBtc, isArithmeticExpr, newId, parseUInt } from '../utils/format'
import IconBtn from './IconBtn.vue'

const props = defineProps<{
  outputs: UiOutput[]
  network: NetworkId
  computedChangeSat: number | null
  changeError: string
}>()

const emit = defineEmits<{
  (e: 'update:outputs', v: UiOutput[]): void
  (e: 'inspect', payload: { title: string; hex: string }): void
  (e: 'openScriptAddr', output?: UiOutput): void
}>()

function addOutput(mode: OutputMode) {
  emit('update:outputs', [
    ...props.outputs,
    {
      id: newId(),
      mode,
      address: '',
      opReturnEncoding: 'utf8',
      opReturnValue: '',
      scriptPubKey: mode === 'op_return' ? '6a' : '',
      amount: mode === 'op_return' ? '0' : '',
      isChange: false,
    },
  ])
}

function removeOutput(id: string) {
  emit(
    'update:outputs',
    props.outputs.filter((o) => o.id !== id),
  )
}

function patchOutput(id: string, patch: Partial<UiOutput>) {
  emit(
    'update:outputs',
    props.outputs.map((o) => (o.id === id ? { ...o, ...patch } : o)),
  )
}

function setMode(o: UiOutput, mode: OutputMode) {
  const patch: Partial<UiOutput> = { mode }
  if (mode === 'op_return') {
    patch.isChange = false
    patch.amount = '0'
    try {
      const r =
        o.opReturnEncoding === 'utf8'
          ? buildOpReturnUtf8(o.opReturnValue)
          : buildOpReturnHex(o.opReturnValue)
      patch.scriptPubKey = r.scriptPubKey
    } catch {
      patch.scriptPubKey = '6a'
    }
  } else if (mode === 'script' && o.mode === 'op_return' && !o.opReturnValue &&
      ['6a', '6a00'].includes(o.scriptPubKey.toLowerCase())) {
    patch.scriptPubKey = ''
  } else if (mode === 'address') {
    try {
      const r = addressToScript(o.address, props.network)
      patch.scriptPubKey = r.scriptPubKey
      if (r.kind === 'P2A') patch.isChange = false
    } catch {
      patch.scriptPubKey = ''
    }
  }
  patchOutput(o.id, patch)
}

function onAddressChange(o: UiOutput, addr: string) {
  let scriptPubKey = ''
  let isP2a = false
  if (addr.trim()) {
    try {
      const r = addressToScript(addr, props.network)
      scriptPubKey = r.scriptPubKey
      isP2a = r.kind === 'P2A'
    } catch {
      scriptPubKey = ''
    }
  }
  const patch: Partial<UiOutput> = { address: addr, scriptPubKey }
  if (isP2a && o.isChange) {
    patch.isChange = false
  }
  patchOutput(o.id, patch)
}

function onRawScriptChange(o: UiOutput, spk: string) {
  const clean = spk.replace(/\s+/g, '').toLowerCase()
  const patch: Partial<UiOutput> = { scriptPubKey: spk }
  if ((clean === '51024e73' || clean.startsWith('6a')) && o.isChange) {
    patch.isChange = false
  }
  patchOutput(o.id, patch)
}

function onOpReturnChange(o: UiOutput, encoding: OpReturnEncoding, value: string) {
  let scriptPubKey = ''
  try {
    const r = encoding === 'utf8' ? buildOpReturnUtf8(value) : buildOpReturnHex(value)
    scriptPubKey = r.scriptPubKey
  } catch {
    scriptPubKey = ''
  }
  patchOutput(o.id, { opReturnEncoding: encoding, opReturnValue: value, scriptPubKey })
}

function toggleChange(id: string) {
  emit(
    'update:outputs',
    props.outputs.map((o) => {
      if (o.id === id) {
        return { ...o, isChange: !o.isChange }
      }
      return { ...o, isChange: false }
    }),
  )
}

function validateOutput(o: UiOutput): {
  kind?: ScriptKind
  kindName?: string
  dustLimit?: number
  asm?: string
  address?: string | null
  opReturnLen?: number
  exceeds80?: boolean
  resolvedSpk?: string
  error?: string
} {
  if (o.mode === 'address') {
    if (!o.address.trim()) return { error: '请输入收款地址' }
    try {
      const r = addressToScript(o.address, props.network)
      return {
        kind: r.kind,
        kindName: r.kindName,
        dustLimit: r.dustLimit,
        address: r.address,
        resolvedSpk: r.scriptPubKey,
      }
    } catch (e: unknown) {
      return { error: String(e) }
    }
  }
  if (o.mode === 'op_return') {
    try {
      const r =
        o.opReturnEncoding === 'utf8'
          ? buildOpReturnUtf8(o.opReturnValue)
          : buildOpReturnHex(o.opReturnValue)
      return {
        kind: 'OPRETURN',
        kindName: 'OP_RETURN',
        dustLimit: 0,
        asm: r.asm,
        opReturnLen: r.dataLen,
        exceeds80: r.exceedsStandard80,
        resolvedSpk: r.scriptPubKey,
      }
    } catch (e: unknown) {
      return { error: String(e) }
    }
  }
  if (!o.scriptPubKey.trim()) return { error: '请输入 scriptPubKey hex' }
  try {
    const r = inspectScriptHex(o.scriptPubKey, props.network)
    return {
      kind: r.kind,
      kindName: r.kindName,
      dustLimit: r.dustLimit,
      asm: r.asm,
      address: r.address,
      resolvedSpk: o.scriptPubKey.replace(/\s+/g, ''),
    }
  } catch (e: unknown) {
    return { error: String(e) }
  }
}

function displayAmount(o: UiOutput): number | null {
  if (o.isChange) return props.computedChangeSat
  return parseUInt(o.amount) ?? evalSatExpression(o.amount)
}

function commitAmountExpr(o: UiOutput) {
  if (o.isChange) return
  if (!isArithmeticExpr(o.amount)) return
  const evaluated = evalSatExpression(o.amount)
  if (evaluated !== null) {
    patchOutput(o.id, { amount: String(evaluated) })
  }
}
</script>

<template>
  <section class="card">
    <div class="card-header section-header">
      <h2 class="card-title">
        Outputs 输出
        <span class="badge">{{ outputs.length }}</span>
      </h2>
      <div class="row section-actions outputs-actions">
        <button class="btn btn-sm btn-primary" @click="addOutput('address')">+ 收款地址</button>
        <button class="btn btn-sm" @click="addOutput('op_return')">+ OP_RETURN</button>
        <button class="btn btn-sm" @click="addOutput('script')">+ 原始脚本</button>
        <button class="btn btn-sm" @click="emit('openScriptAddr')">+ P2SH / P2WSH</button>
      </div>
    </div>

    <div class="card-body">
      <div v-if="outputs.length === 0" class="muted" style="text-align: center; padding: 16px 8px">
        暂无输出
      </div>

      <div v-for="(out, idx) in outputs" :key="out.id" class="item-card">
        <template v-for="meta in [validateOutput(out)]" :key="out.id">
          <div class="item-head output-item-head">
            <div class="row output-head-title">
              <strong>Output #{{ idx }}</strong>
              <span v-if="meta.kindName" class="badge badge-blue">{{ meta.kindName }}</span>
              <span v-if="out.isChange" class="badge badge-green">找零</span>
            </div>

            <div class="segmented output-mode-seg">
              <button :class="{ active: out.mode === 'address' }" @click="setMode(out, 'address')">
                地址
              </button>
              <button
                :class="{ active: out.mode === 'op_return' }"
                @click="setMode(out, 'op_return')"
              >
                OP_RETURN
              </button>
              <button :class="{ active: out.mode === 'script' }" @click="setMode(out, 'script')">
                原始脚本
              </button>
            </div>

            <div class="row output-head-actions">
              <IconBtn
                v-if="meta.resolvedSpk"
                title="查看 scriptPubKey 脚本"
                @click="
                  emit('inspect', {
                    title: `Output #${idx} scriptPubKey`,
                    hex: meta.resolvedSpk!,
                  })
                "
              />
              <button
                v-if="out.mode !== 'op_return'"
                :disabled="!out.isChange && (meta.kind === 'P2A' || meta.kind === 'OPRETURN')"
                class="btn btn-sm"
                :class="out.isChange ? 'btn-success' : ''"
                @click="toggleChange(out.id)"
              >
                {{ out.isChange ? '✓ 找零' : '设为找零' }}
              </button>
              <button class="btn btn-sm btn-danger" @click="removeOutput(out.id)">删除</button>
            </div>
            <div v-if="out.mode !== 'op_return' && (meta.kind === 'P2A' || meta.kind === 'OPRETURN')" class="muted output-change-note">
              {{ meta.kind === 'P2A' ? '任何人可花费' : 'OP_RETURN 不可花费' }}，不能找零
            </div>
          </div>

          <!-- Address Mode -->
          <div v-if="out.mode === 'address'" class="field">
            <label class="field-label">收款地址（{{ network }}）</label>
            <input
              class="input mono"
              :value="out.address"
              @input="onAddressChange(out, ($event.target as HTMLInputElement).value)"
            />
          </div>

          <!-- OP_RETURN Mode -->
          <template v-else-if="out.mode === 'op_return'">
            <div class="field">
              <div class="field-label">
                <span>OP_RETURN 载荷</span>
                <div class="segmented">
                  <button
                    :class="{ active: out.opReturnEncoding === 'utf8' }"
                    @click="onOpReturnChange(out, 'utf8', out.opReturnValue)"
                  >
                    UTF-8
                  </button>
                  <button
                    :class="{ active: out.opReturnEncoding === 'hex' }"
                    @click="onOpReturnChange(out, 'hex', out.opReturnValue)"
                  >
                    Hex
                  </button>
                </div>
              </div>
              <input
                class="input"
                :class="{ mono: out.opReturnEncoding === 'hex' }"
                :value="out.opReturnValue"
                @input="onOpReturnChange(out, out.opReturnEncoding, ($event.target as HTMLInputElement).value)"
              />
              <div class="row" style="justify-content: space-between">
                <span class="muted">
                  {{ meta.opReturnLen ?? 0 }} B
                  <span v-if="meta.exceeds80" style="color: var(--warning); font-weight: 600">
                    （超过 80 B，部分旧版节点可能不转发）
                  </span>
                </span>
                <span v-if="meta.resolvedSpk" class="muted mono" style="font-size: 12.5px">
                  {{ meta.resolvedSpk }}
                </span>
              </div>
            </div>
          </template>

          <!-- Raw ScriptPubKey Mode -->
          <div v-else class="field">
            <div class="field-label">
              <span class="label-inline">
                <span>原始 scriptPubKey (hex)</span>
                <IconBtn
                  v-if="meta.resolvedSpk"
                  title="查看 scriptPubKey 脚本"
                  @click="
                    emit('inspect', {
                      title: `Output #${idx} scriptPubKey`,
                      hex: meta.resolvedSpk!,
                    })
                  "
                />
              </span>
            </div>
            <input
              class="input mono"
              :value="out.scriptPubKey"
              @input="onRawScriptChange(out, ($event.target as HTMLInputElement).value)"
            />
            <div v-if="meta.kind === 'UNKNOWN'" class="alert alert-warning">
              未识别为常见标准输出。采用默认策略的节点通常不会转发含非标准输出的交易，即使它符合共识规则。
              <button class="btn btn-sm" @click="emit('openScriptAddr', out)">用 P2SH / P2WSH 封装</button>
            </div>
            <div v-if="meta.asm" class="muted mono" style="font-size: 12.5px">ASM: {{ meta.asm }}</div>
            <div v-if="meta.address" class="addr-out mono">
              地址：{{ meta.address }}
            </div>
          </div>

          <div v-if="meta.error" class="alert alert-danger">{{ meta.error }}</div>

          <!-- Amount row -->
          <div class="field">
            <label class="field-label">
              <span>金额 (sat)</span>
              <span v-if="displayAmount(out) !== null" class="muted">
                <template v-if="!out.isChange && isArithmeticExpr(out.amount)">
                  = {{ displayAmount(out) }} sat ·
                </template>
                {{ formatBtc(displayAmount(out)!) }}
              </span>
            </label>
            <input
              v-if="!out.isChange"
              class="input mono"
              :value="out.amount"
              @input="patchOutput(out.id, { amount: ($event.target as HTMLInputElement).value })"
              @blur="commitAmountExpr(out)"
              @keydown.enter="commitAmountExpr(out)"
            />
            <input
              v-else
              class="input mono"
              readonly
              style="background: #f0fdf4; border-color: #86efac"
              :value="computedChangeSat !== null ? String(computedChangeSat) : ''"
            />
            <div v-if="out.isChange && changeError" class="alert alert-danger">{{ changeError }}</div>
            <div
              v-else-if="meta.kind === 'OPRETURN' && displayAmount(out) !== null && displayAmount(out)! > 0"
              class="alert alert-danger"
            >
              烧币警告：OP_RETURN 输出带有 {{ displayAmount(out) }} sat，这些 BTC 将被永久销毁！
            </div>
            <div
              v-else-if="meta.kind === 'P2A' && displayAmount(out) !== null && displayAmount(out)! > 1000"
              class="alert alert-warning"
            >
              高额 P2A 警告：P2A (Anyone-Can-Spend) 锚点任何人均可花走，请确认金额（通常仅需 240 sat）！
            </div>
            <div
              v-else-if="
                meta.dustLimit !== undefined &&
                meta.dustLimit > 0 &&
                displayAmount(out) !== null &&
                displayAmount(out)! < meta.dustLimit
              "
              class="alert alert-warning"
            >
              Dust 警告：{{ displayAmount(out) }} sat 低于 {{ meta.kindName }} 最小粉尘阈值（{{ meta.dustLimit }} sat）
            </div>
          </div>
        </template>
      </div>
    </div>
  </section>
</template>
