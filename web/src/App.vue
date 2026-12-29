<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { readDraft, writeDraft } from './utils/drafts'
import type {
  EstimateReport,
  LoadedPubkeyOption,
  NetworkId,
  TxInJson,
  TxJson,
  TxOutJson,
  UiInput,
  UiOutput,
} from './types'
import {
  addressToScript,
  buildOpReturnHex,
  buildOpReturnUtf8,
  estimateTxJson,
  inspectScriptHex,
  renderQrSvg,
  verifySavedPartial,
} from './wasmClient'
import {
  DEFAULT_API_URLS,
  normalizeBaseUrl,
  verifyApiNetwork,
} from './mempoolApi'
import {
  copyToClipboard,
  defaultSighashForKind,
  downloadTextFile,
  effectiveSighash,
  evalSatExpression,
  formatSats,
  isNonAllSighash,
  isSigPlaceholder,
  newId,
  parseU32,
  parseUInt,
  sighashShortName,
} from './utils/format'
import InputsSection from './components/InputsSection.vue'
import OutputsSection from './components/OutputsSection.vue'
import TxOverviewCard from './components/TxOverviewCard.vue'
import HotSignPanel from './components/HotSignPanel.vue'
import SignedTxVerifyPanel from './components/SignedTxVerifyPanel.vue'
import ImportModal from './components/ImportModal.vue'
import ScriptInfoModal from './components/ScriptInfoModal.vue'
import ScriptAddressModal from './components/ScriptAddressModal.vue'

// Non-secret UI config persisted in localStorage
const LS_NETWORK = 'btcsigner_network'
const LS_API_MAP = 'btcsigner_api_urls'
const LS_OFFLINE = 'btcsigner_offline_mode'

function savedPreference(key: string) {
  try { return localStorage.getItem(key) } catch { return null }
}

function loadSavedNetwork(): NetworkId {
  const v = savedPreference(LS_NETWORK)
  return v === 'testnet4' ? 'testnet4' : 'mainnet'
}

function loadSavedOfflineMode(): boolean {
  return savedPreference(LS_OFFLINE) === '1'
}

function loadSavedApiMap(): Record<NetworkId, string> {
  try {
    const raw = localStorage.getItem(LS_API_MAP)
    if (raw) {
      const obj = JSON.parse(raw)
      return {
        mainnet: typeof obj.mainnet === 'string' && obj.mainnet ? obj.mainnet : DEFAULT_API_URLS.mainnet,
        testnet4: typeof obj.testnet4 === 'string' && obj.testnet4 ? obj.testnet4 : DEFAULT_API_URLS.testnet4,
      }
    }
  } catch {
    // ignore corrupted localStorage
  }
  return { ...DEFAULT_API_URLS }
}

const network = ref<NetworkId>(loadSavedNetwork())
const apiUrlMap = ref<Record<NetworkId, string>>(loadSavedApiMap())
const apiBaseUrl = computed({
  get: () => apiUrlMap.value[network.value],
  set: (v: string) => {
    apiUrlMap.value = { ...apiUrlMap.value, [network.value]: v }
    localStorage.setItem(LS_API_MAP, JSON.stringify(apiUrlMap.value))
  },
})

// API verification, offline toggle & manual fee rate
const offlineMode = ref<boolean>(loadSavedOfflineMode())
const apiStatus = ref<'idle' | 'checking' | 'ok' | 'mismatch' | 'error'>('idle')
const apiStatusText = ref('')
const showMobileApi = ref(false)
const targetFeeRate = ref('1')

watch(apiStatus, (st) => {
  if (st === 'mismatch' || st === 'error') {
    showMobileApi.value = true
  }
})

function scrollToSection(id: string) {
  const el = document.getElementById(id)
  if (!el) return
  el.scrollIntoView({ behavior: 'smooth', block: 'start' })
}

// Transaction state
const version = ref('2')
const lockTime = ref('0')
const rbfEnabled = ref(true)
const inputs = ref<UiInput[]>([])
const outputs = ref<UiOutput[]>([])

// Signing, verify/broadcast & modals
const signTab = ref<'cold' | 'hot'>('cold')
const signedHex = ref('')
// Keep the original signing policy across all patches for one transaction.
const signing = shallowRef<{
  draft: TxJson
  templates: Map<string, UiInput>
} | null>(null)
const showPrettyJson = ref(false)
const showJsonQr = ref(false)
const showImportModal = ref(false)
const showScriptAddrModal = ref(false)
const scriptTarget = ref<UiOutput | undefined>()
function openScriptAddr(output?: UiOutput) {
  scriptTarget.value = output
  showScriptAddrModal.value = true
}
const loadedPubkeys = ref<LoadedPubkeyOption[]>([])

// Script inspector modal
const scriptModal = ref({ open: false, title: '', hex: '' })
function openScriptInspector(payload: { title: string; hex: string }) {
  scriptModal.value = { open: true, title: payload.title, hex: payload.hex }
}

// Toast
const toastMsg = ref('')
let toastTimer: number | undefined
function notify(msg: string) {
  toastMsg.value = msg
  if (toastTimer) window.clearTimeout(toastTimer)
  toastTimer = window.setTimeout(() => {
    toastMsg.value = ''
  }, 2600)
}

async function checkApi() {
  if (offlineMode.value) return
  apiStatus.value = 'checking'
  apiStatusText.value = '检查端点...'
  const base = normalizeBaseUrl(apiBaseUrl.value)
  if (!base) {
    apiStatus.value = 'error'
    apiStatusText.value = 'API URL 不能为空'
    return
  }
  try {
    const netRes = await verifyApiNetwork(base, network.value)
    if (netRes.ok) {
      apiStatus.value = 'ok'
      apiStatusText.value = `已验证 ${network.value}`
    } else {
      apiStatus.value = 'mismatch'
      apiStatusText.value = `端点网络不匹配（实际为 ${netRes.detectedNetwork}，当前选择 ${network.value}）`
    }
  } catch (e: unknown) {
    apiStatus.value = 'error'
    apiStatusText.value = `无法连接 API：${String(e)}`
  }
}

function toggleOfflineMode() {
  offlineMode.value = !offlineMode.value
  if (offlineMode.value) {
    localStorage.setItem(LS_OFFLINE, '1')
    apiStatus.value = 'idle'
    apiStatusText.value = ''
    notify('已切换为离线模式（不会发送任何外部网络请求）')
  } else {
    localStorage.removeItem(LS_OFFLINE)
    apiStatus.value = 'idle'
    apiStatusText.value = ''
    notify('已退出离线模式（可按需点击「检测」或查询链上 UTXO）')
  }
}

function switchNetwork(next: NetworkId) {
  if (network.value === next) return
  if (signing.value || dirty) {
    const previous = { signing: signing.value, inputs: inputs.value, hex: signedHex.value }
    discardSignatures()
    if (!saveDraft() && !window.confirm('草稿保存失败，切换网络将丢失当前编辑。继续？')) {
      signing.value = previous.signing
      inputs.value = previous.inputs
      signedHex.value = previous.hex
      return
    }
  }
  signTab.value = 'cold'
  network.value = next
  try { localStorage.setItem(LS_NETWORK, next) } catch { notify('未能记住网络设置') }
  clearEditor()
  restoreDraft()
  dirty = false
  apiStatus.value = 'idle'
  apiStatusText.value = ''
}

function resetApiUrl() {
  apiBaseUrl.value = DEFAULT_API_URLS[network.value]
  apiStatus.value = 'idle'
  apiStatusText.value = ''
}

interface BuiltState {
  txJson: TxJson | null
  report: EstimateReport | null
  computedChangeSat: number | null
  changeError: string
  blockingErrors: string[]
  warnings: string[]
}

const built = computed<BuiltState>(() => {
  const blockingErrors: string[] = []
  const warnings: string[] = []

  if (apiStatus.value === 'mismatch') {
    warnings.push(apiStatusText.value + '，请检查自定义 API URL')
  }

  const ver = parseUInt(version.value)
  if (ver === null || ver === 0 || ver > 0x7fffffff) {
    blockingErrors.push('交易 version 无效')
  }
  const lt = parseUInt(lockTime.value)
  if (lt === null || lt > 0xffffffff) {
    blockingErrors.push('交易 lockTime 无效')
  }
  if (inputs.value.length === 0) {
    blockingErrors.push('请至少添加 1 条输入')
  }
  if (outputs.value.length === 0) {
    blockingErrors.push('请至少添加 1 条输出')
  }

  const txIns: TxInJson[] = []
  for (let i = 0; i < inputs.value.length; i++) {
    const inp = inputs.value[i]
    const txid = inp.outpointTxId.trim().toLowerCase()
    const vout = parseUInt(inp.outpointIndex)
    const seq = parseU32(inp.sequence)

    if (!/^[0-9a-f]{64}$/.test(txid)) {
      blockingErrors.push(`Input #${i}: txid 无效（需 64 位 hex）`)
    }
    if (vout === null || vout > 0xffffffff) {
      blockingErrors.push(`Input #${i}: vout 无效`)
    }
    if (seq === null || seq > 0xffffffff) {
      blockingErrors.push(`Input #${i}: sequence 无效`)
    }

    const prevAmt =
      inp.prevAmount.trim() === ''
        ? undefined
        : (parseUInt(inp.prevAmount) ?? evalSatExpression(inp.prevAmount))
    if (inp.prevAmount.trim() !== '' && prevAmt === null) {
      blockingErrors.push(`Input #${i}: prevAmount 必须为非负整数`)
    }

    if (inp.mode === 'sign') {
      const spkHex = inp.prevScriptPubKey.replace(/\s+/g, '').toLowerCase()
      let spkKind: string | null = null
      if (!spkHex) {
        blockingErrors.push(`Input #${i}: 待签名模式必须提供 prevScriptPubKey`)
      } else {
        try {
          const info = inspectScriptHex(spkHex, network.value)
          spkKind = info.kind
          if ((info.kind === 'P2WPKH' || info.kind === 'P2TR') && prevAmt === undefined) {
            blockingErrors.push(`Input #${i}: ${info.kindName} 签名必须填写 prevAmount`)
          }
          if (info.kind !== 'P2WPKH' && info.kind !== 'P2PKH' && info.kind !== 'P2TR') {
            warnings.push(
              `Input #${i}: 脚本类型为 ${info.kindName}，不支持自动签名（请切换为「自定义脚本」）`,
            )
          }
        } catch {
          blockingErrors.push(`Input #${i}: prevScriptPubKey hex 无效`)
        }
      }

      const defSh = defaultSighashForKind(spkKind)
      const effSh = effectiveSighash(inp.sighash, spkKind)
      if (isNonAllSighash(effSh)) {
        warnings.push(
          `Input #${i}: 使用非 SIGHASH_ALL（${sighashShortName(effSh)} / 0x${effSh.toString(16).padStart(2, '0')}）`,
        )
      }

      txIns.push({
        outpointTxId: txid,
        outpointIndex: vout ?? 0,
        sequence: seq ?? 0xfffffffd,
        scriptSig: '',
        witness: [],
        prevScriptPubKey: spkHex || undefined,
        prevAmount: prevAmt ?? undefined,
        sighash: effSh !== defSh ? effSh : undefined,
      })
    } else {
      const spkHex = inp.prevScriptPubKey.replace(/\s+/g, '').toLowerCase()
      const useRawScriptSig = inp.scriptSigMode === 'raw'
      const rawScriptSig = useRawScriptSig ? inp.scriptSig.replace(/\s+/g, '').toLowerCase() : ''
      if (rawScriptSig && (!/^[0-9a-f]*$/.test(rawScriptSig) || rawScriptSig.length % 2 !== 0)) {
        blockingErrors.push(`Input #${i}: scriptSig hex 无效`)
      }

      const scriptSigItems = useRawScriptSig
        ? []
        : inp.scriptSigItems.map((item, si) => {
            const trimmed = item.trim()
            if (isSigPlaceholder(trimmed)) return trimmed
            const clean = trimmed.replace(/\s+/g, '').toLowerCase()
            if (clean && (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0)) {
              blockingErrors.push(`Input #${i} scriptSigItems[${si}]: hex 无效`)
            }
            return clean
          })

      const witness = inp.witness.map((w, wi) => {
        const trimmed = w.trim()
        if (isSigPlaceholder(trimmed)) return trimmed
        const clean = trimmed.replace(/\s+/g, '').toLowerCase()
        if (clean && (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0)) {
          blockingErrors.push(`Input #${i} witness[${wi}]: hex 无效`)
        }
        return clean
      })

      const hasSlots =
        witness.some((w) => isSigPlaceholder(w)) ||
        scriptSigItems.some((s) => isSigPlaceholder(s))
      const hasExplicitUnlock =
        rawScriptSig.length > 0 || scriptSigItems.length > 0 || witness.length > 0

      let spkKind: string | null = null
      if (hasSlots) {
        if (!spkHex) {
          blockingErrors.push(`Input #${i}: 含 @sig 占位符时必须提供 prevScriptPubKey`)
        } else {
          try {
            const info = inspectScriptHex(spkHex, network.value)
            spkKind = info.kind
            if (info.kind !== 'P2WSH' && info.kind !== 'P2SH') {
              blockingErrors.push(
                `Input #${i}: @sig 占位符仅支持 P2WSH / P2SH / P2SH-P2WSH / P2SH-P2WPKH（当前为 ${info.kindName}）`,
              )
            }
            if (info.kind === 'P2WSH' && prevAmt === undefined) {
              blockingErrors.push(`Input #${i}: P2WSH 签名必须填写 prevAmount`)
            }
          } catch {
            blockingErrors.push(`Input #${i}: prevScriptPubKey hex 无效`)
          }
        }
      } else if (spkHex && (!/^[0-9a-f]*$/.test(spkHex) || spkHex.length % 2 !== 0)) {
        blockingErrors.push(`Input #${i}: prevScriptPubKey hex 无效`)
      }

      const effSh = hasSlots ? effectiveSighash(inp.sighash, spkKind) : 0x01
      if (hasSlots && isNonAllSighash(effSh)) {
        warnings.push(
          `Input #${i}: 默认 SigHash 使用非 SIGHASH_ALL（${sighashShortName(effSh)} / 0x${effSh.toString(16).padStart(2, '0')}）`,
        )
      }

      // When custom mode has no @sig AND no explicit unlock items (e.g. empty-unlock P2A),
      // omit prevScriptPubKey so core treats it as already-satisfied passthrough.
      const exportedSpk = hasSlots || hasExplicitUnlock ? spkHex || undefined : undefined

      txIns.push({
        outpointTxId: txid,
        outpointIndex: vout ?? 0,
        sequence: seq ?? 0xfffffffd,
        scriptSig: rawScriptSig,
        scriptSigItems: scriptSigItems.length > 0 ? scriptSigItems : undefined,
        witness,
        prevScriptPubKey: exportedSpk,
        prevAmount: prevAmt ?? undefined,
        sighash: hasSlots && effSh !== 0x01 ? effSh : undefined,
      })
    }
  }

  // BIP341: non-ANYONECANPAY P2TR signing commits to prevScriptPubKey + prevAmount of ALL inputs
  for (let i = 0; i < txIns.length; i++) {
    const ti = txIns[i]
    if (inputs.value[i]?.mode !== 'sign' || !ti.prevScriptPubKey) continue
    try {
      const info = inspectScriptHex(ti.prevScriptPubKey, network.value)
      if (info.kind === 'P2TR') {
        const sh = ti.sighash ?? 0x00
        const isAcp = sh === 0x81 || sh === 0x82 || sh === 0x83
        if (!isAcp) {
          for (let j = 0; j < txIns.length; j++) {
            if (!txIns[j].prevScriptPubKey || txIns[j].prevAmount === undefined) {
              blockingErrors.push(
                `Input #${i} (P2TR): 非 ANYONECANPAY 签名要求所有输入提供 prevScriptPubKey 和 prevAmount（Input #${j} 缺失；混用透传输入请将 P2TR 设为 ALL|ACP）`,
              )
              break
            }
          }
        }
      }
    } catch {
      // invalid script already reported above
    }
  }

  const txOuts: TxOutJson[] = []
  let changeIdx = -1
  let nonChangeOutSum = 0

  for (let i = 0; i < outputs.value.length; i++) {
    const out = outputs.value[i]
    let spkHex = ''

    if (out.mode === 'address') {
      if (!out.address.trim()) {
        blockingErrors.push(`Output #${i}: 请填写收款地址`)
      } else {
        try {
          spkHex = addressToScript(out.address, network.value).scriptPubKey
        } catch (e: unknown) {
          blockingErrors.push(`Output #${i}: ${String(e)}`)
        }
      }
    } else if (out.mode === 'op_return') {
      try {
        const r =
          out.opReturnEncoding === 'utf8'
            ? buildOpReturnUtf8(out.opReturnValue)
            : buildOpReturnHex(out.opReturnValue)
        spkHex = r.scriptPubKey
        if (r.exceedsStandard80) {
          warnings.push(`Output #${i}: OP_RETURN 数据 ${r.dataLen} B 超过 80 B，部分旧版或限制数据载荷的节点可能不转发`)
        }
      } catch (e: unknown) {
        blockingErrors.push(`Output #${i}: OP_RETURN 无效 (${String(e)})`)
      }
    } else {
      const clean = out.scriptPubKey.replace(/\s+/g, '').toLowerCase()
      if (!clean) {
        blockingErrors.push(`Output #${i}: 请填写 scriptPubKey hex`)
      } else if (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0) {
        blockingErrors.push(`Output #${i}: scriptPubKey hex 无效`)
      } else {
        spkHex = clean
      }
    }

    if (out.isChange) {
      changeIdx = i
      txOuts.push({ amount: 0, scriptPubKey: spkHex })
    } else {
      const amt = parseUInt(out.amount) ?? evalSatExpression(out.amount)
      if (amt === null) {
        blockingErrors.push(`Output #${i}: 请填写有效金额 (sat)`)
      } else {
        nonChangeOutSum += amt
      }
      txOuts.push({ amount: amt ?? 0, scriptPubKey: spkHex })
    }
  }

  let computedChangeSat: number | null = null
  let changeError = ''

  let draftTxJson: TxJson = {
    version: ver ?? 2,
    lockTime: lt ?? 0,
    in: txIns,
    out: txOuts,
  }

  let report: EstimateReport | null = null
  try {
    const provReport = estimateTxJson(draftTxJson, network.value)

    if (changeIdx >= 0) {
      const rate = Number(targetFeeRate.value)
      if (!Number.isFinite(rate) || rate < 0) {
        changeError = '费率无效'
        blockingErrors.push('找零计算失败：费率无效')
      } else if (!provReport.estimate.allInputsHaveAmount) {
        changeError = '存在未填 prevAmount 的输入，无法自动计算找零'
        blockingErrors.push(changeError)
      } else {
        const neededFee = Math.ceil(provReport.estimate.vsize * rate)
        const change = provReport.estimate.totalIn - nonChangeOutSum - neededFee
        if (change < 0) {
          changeError = `余额不足（缺少 ${formatSats(-change)}）`
          blockingErrors.push(`找零不足：${changeError}`)
          computedChangeSat = change
        } else {
          computedChangeSat = change
          const updatedOuts = txOuts.map((o, idx) =>
            idx === changeIdx ? { ...o, amount: change } : o,
          )
          draftTxJson = { ...draftTxJson, out: updatedOuts }
          report = estimateTxJson(draftTxJson, network.value)
        }
      }
    }

    if (!report) {
      report = provReport
    }

    const est = report.estimate
    if (est.outputExceedsInput) {
      blockingErrors.push(
        `输出总额 (${formatSats(est.totalOut)}) 大于输入总额 (${formatSats(est.totalIn)})`,
      )
    }
    if (!est.allInputsHaveAmount && inputs.value.length > 0) {
      warnings.push('部分输入未填写 prevAmount，无法计算总输入与矿工费')
    }
    if (est.fee !== null) {
      if (est.fee === 0 && est.totalIn > 0) {
        warnings.push('当前矿工费为 0 sat')
      } else if (
        (est.totalIn > 0 && est.fee > est.totalIn * 0.1 && est.fee > 10_000) ||
        (est.feeRateSatVb !== null && est.feeRateSatVb > 200) ||
        est.fee > 100_000
      ) {
        warnings.push(
          `高手续费警告：${formatSats(est.fee)}（${(est.feeRateSatVb ?? 0).toFixed(1)} sat/vB）`,
        )
      }
    }
    for (const oc of report.outputs) {
      if (oc.kind === 'OPRETURN' && outputs.value[oc.index]?.isChange) {
        blockingErrors.push(`Output #${oc.index}: 禁止将 OP_RETURN 设为找零输出`)
      }
      if (oc.kind === 'OPRETURN' && oc.amount > 0) {
        warnings.push(
          `Output #${oc.index}: OP_RETURN 金额为 ${formatSats(oc.amount)}，这些 BTC 将被永久销毁！`,
        )
      }
      if (oc.kind === 'P2A' && oc.amount > 1000) {
        warnings.push(
          `Output #${oc.index}: P2A (Anyone-Can-Spend) 金额高达 ${formatSats(oc.amount)}，任何人/矿工均可直接花走！`,
        )
      }
      if (oc.kind === 'P2A' && outputs.value[oc.index]?.isChange) {
        blockingErrors.push(`Output #${oc.index}: 禁止将 P2A (Anyone-Can-Spend) 设为找零输出`)
      }
      if (oc.isDust) {
        warnings.push(`Output #${oc.index} 低于 ${oc.kindName} Dust 阈值（${oc.dustLimit} sat）`)
      }
    }
    if (lt !== null && lt !== 0) {
      warnings.push(`交易设置了非零 lockTime（${lt}），请确认时间锁符合预期`)
    }
    for (const ic of report.inputs) {
      if (ic.templateSlots > 0) {
        for (const shCode of ic.nonAllSighashes) {
          warnings.push(
            `Input #${ic.index}: @sig 槽使用非 SIGHASH_ALL（${sighashShortName(shCode)} / 0x${shCode.toString(16).padStart(2, '0')}）`,
          )
        }
      }
    }
    if (est.hasUnknownInputWeight) {
      warnings.push('含非标准待签输入，预估 vsize 仅供参考')
    }
  } catch (e: unknown) {
    if (blockingErrors.length === 0) {
      blockingErrors.push(`交易校验失败：${String(e)}`)
    }
  }

  return {
    txJson: blockingErrors.length === 0 ? draftTxJson : null,
    report,
    computedChangeSat,
    changeError,
    blockingErrors,
    warnings,
  }
})

// Unlocking data changes with each patch. Only the transaction and its prevouts
// identify the draft to which the pending signatures belong.
function transactionKey(tx: TxJson | null): string {
  if (!tx) return network.value
  return JSON.stringify([
    network.value, tx.version, tx.lockTime,
    tx.in.map(i => [i.outpointTxId.toLowerCase(), i.outpointIndex, i.sequence,
      i.prevAmount, i.prevScriptPubKey?.toLowerCase()]),
    tx.out.map(o => [o.amount, o.scriptPubKey.toLowerCase()]),
  ])
}

const draftKey = computed(() => transactionKey(built.value.txJson))

function discardSignatures() {
  signedHex.value = ''
  const session = signing.value
  if (!session) return
  signing.value = null
  // Keep edits to outpoints, amounts and ordering. Only roll back unlocking
  // fields filled by this session, matching surviving inputs by their UI IDs.
  inputs.value = inputs.value.map(input => {
    const original = session.templates.get(input.id)
    if (!original) return input
    return {
      ...input,
      mode: original.mode,
      scriptSigMode: original.scriptSigMode,
      scriptSig: original.scriptSig,
      scriptSigItems: original.scriptSigItems,
      witness: original.witness,
      sighash: original.sighash,
    }
  })
  notify('交易已变更，已撤销合并的签名，请重新签名')
}

watch(draftKey, () => {
  if (signing.value && transactionKey(signing.value.draft) === draftKey.value) return
  discardSignatures()
})

function reorder(list: 'inputs' | 'outputs', from: number, to: number) {
  const rows = list === 'inputs' ? inputs.value : outputs.value
  if (!rows[from] || !rows[to] || from === to) return
  const warnings: string[] = []
  if (signing.value || signedHex.value) warnings.push('将撤销本次合并的签名并清空回填内容。')
  const policy = signing.value?.draft ?? built.value.txJson
  if (policy?.in.some(i => (i.sighash !== undefined && (i.sighash & 0x1f) === 3) ||
      [...i.witness, ...(i.scriptSigItems ?? [])].some(v => isSigPlaceholder(v) && /:single/i.test(v)))) {
    warnings.push('SIGHASH_SINGLE 按序号配对输入和输出，请重新核对。')
  }
  if (built.value.report?.inputs.some(i => i.passthrough && !signing.value?.templates.has(inputs.value[i.index].id))) {
    warnings.push('已有透传解锁数据将保留，其中的签名可能失效。')
  }
  if (warnings.length && !window.confirm(warnings.join('\n') + '\n确认调整顺序？')) return
  discardSignatures()
  function move<T>(items: T[]) {
    const copy = [...items]
    copy.splice(to, 0, copy.splice(from, 1)[0])
    return copy
  }
  if (list === 'inputs') inputs.value = move(inputs.value)
  else outputs.value = move(outputs.value)
}

const jsonQr = computed<{ svg: string; error: string }>(() => {
  if (!showJsonQr.value || !built.value.report) return { svg: '', error: '' }
  try {
    return { svg: renderQrSvg(built.value.report.canonicalMinified), error: '' }
  } catch (e: unknown) {
    return { svg: '', error: String(e) }
  }
})

watch(
  () => built.value.txJson,
  (v) => {
    if (!v) showJsonQr.value = false
  },
)

function applyFeeToOutput(outputId: string) {
  const rep = built.value.report
  if (!rep || !rep.estimate.allInputsHaveAmount) {
    notify('请先确保所有输入已填写 prevAmount')
    return
  }
  const rate = Number(targetFeeRate.value)
  if (!Number.isFinite(rate) || rate < 0) {
    notify('费率无效')
    return
  }
  const otherOutSum = outputs.value.reduce((acc, o) => {
    if (o.id === outputId) return acc
    const v = (parseUInt(o.amount) ?? evalSatExpression(o.amount)) ?? 0
    return acc + v
  }, 0)
  const neededFee = Math.ceil(rep.estimate.vsize * rate)
  const newAmt = rep.estimate.totalIn - otherOutSum - neededFee
  if (newAmt < 0) {
    notify(`余额不足（缺少 ${formatSats(-newAmt)}）`)
    return
  }
  outputs.value = outputs.value.map((o) =>
    o.id === outputId ? { ...o, amount: String(newAmt), isChange: false } : o,
  )
  notify(`已按 ${rate} sat/vB 重算金额：${formatSats(newAmt)}（矿工费 ${formatSats(neededFee)}）`)
}

function setChangeOutput(outputId: string) {
  outputs.value = outputs.value.map((o) => ({
    ...o,
    isChange: o.id === outputId,
  }))
  notify('已设为自动找零')
}

async function copyMinifiedJson() {
  if (!built.value.report || built.value.blockingErrors.length > 0) return
  await copyToClipboard(built.value.report.canonicalMinified)
  notify('已复制紧凑 JSON')
}

async function copyPrettyJson() {
  if (!built.value.report || built.value.blockingErrors.length > 0) return
  await copyToClipboard(built.value.report.canonicalPretty)
  notify('已复制格式化 JSON')
}

function downloadJson() {
  if (!built.value.report || built.value.blockingErrors.length > 0) return
  const shortSha = built.value.report.sha256.slice(0, 8)
  downloadTextFile(`unsigned-${network.value}-${shortSha}.json`, built.value.report.canonicalPretty + '\n')
}

function convertImportedInputs(txJson: TxJson): UiInput[] {
  return txJson.in.map((i) => {
    const items = i.scriptSigItems ?? []
    const hasRawScriptSig = Boolean(i.scriptSig?.trim())
    const hasPh =
      i.witness.some((w) => isSigPlaceholder(w)) || items.some((s) => isSigPlaceholder(s))
    const hasUnlock = hasRawScriptSig || items.length > 0 || i.witness.length > 0
    const mode: UiInput['mode'] = hasPh || hasUnlock || !i.prevScriptPubKey ? 'custom' : 'sign'
    return {
      id: newId(),
      mode,
      outpointTxId: i.outpointTxId,
      outpointIndex: String(i.outpointIndex),
      sequence: String(i.sequence),
      prevScriptPubKey: i.prevScriptPubKey ?? '',
      prevAmount: i.prevAmount !== undefined ? String(i.prevAmount) : '',
      sighash: i.sighash ?? null,
      scriptSig: i.scriptSig ?? '',
      scriptSigItems: [...items],
      scriptSigMode: hasRawScriptSig && items.length === 0 ? 'raw' : 'items',
      witness: [...i.witness],
      showAdvanced: false,
    }
  })
}

function convertImportedOutputs(txJson: TxJson): UiOutput[] {
  return txJson.out.map((o) => {
    try {
      const info = inspectScriptHex(o.scriptPubKey, network.value)
      if (info.kind === 'OPRETURN' && info.opReturnHex !== null) {
        return {
          id: newId(),
          mode: 'op_return',
          address: '',
          opReturnEncoding: info.opReturnUtf8 !== null ? 'utf8' : 'hex',
          opReturnValue: info.opReturnUtf8 ?? info.opReturnHex ?? '',
          scriptPubKey: o.scriptPubKey,
          amount: String(o.amount),
          isChange: false,
        }
      }
      if (info.address) {
        return {
          id: newId(),
          mode: 'address',
          address: info.address,
          opReturnEncoding: 'utf8',
          opReturnValue: '',
          scriptPubKey: o.scriptPubKey,
          amount: String(o.amount),
          isChange: false,
        }
      }
    } catch {
      // fall through
    }
    return {
      id: newId(),
      mode: 'script',
      address: '',
      opReturnEncoding: 'utf8',
      opReturnValue: '',
      scriptPubKey: o.scriptPubKey,
      amount: String(o.amount),
      isChange: false,
    }
  })
}

function onImportJson(payload: { txJson: TxJson; append: boolean }) {
  const { txJson, append } = payload
  const importedIns = convertImportedInputs(txJson)
  const importedOuts = convertImportedOutputs(txJson)

  if (append) {
    discardSignatures()
    inputs.value = [...inputs.value, ...importedIns]
    outputs.value = [...outputs.value, ...importedOuts]
    notify(`已追加 ${importedIns.length} 条输入、${importedOuts.length} 条输出`)
  } else {
    signing.value = null
    version.value = String(txJson.version)
    lockTime.value = String(txJson.lockTime)
    rbfEnabled.value = txJson.in.length > 0 && txJson.in.every((i) => i.sequence < 0xfffffffe)
    inputs.value = importedIns
    outputs.value = importedOuts
    signedHex.value = ''
    showJsonQr.value = false
    notify(`已导入 ${importedIns.length} 条输入、${importedOuts.length} 条输出`)
  }
}

function onImportSignedHexForVerify(hex: string) {
  signedHex.value = hex
  notify('已载入至「回填核对与广播」')
}

function onUpdateInputSighash(payload: { index: number; sighash: number | null }) {
  inputs.value = inputs.value.map((inp, idx) =>
    idx === payload.index ? { ...inp, sighash: payload.sighash } : inp,
  )
}

function onLoadPartialJson(txJson: TxJson) {
  const draft = signing.value?.draft ?? built.value.txJson
  if (!draft || transactionKey(txJson) !== draftKey.value) {
    notify('交易已变更，请重新签名')
    return
  }
  onImportJson({ txJson, append: false })
  bindSigningDraft(draft)
  notify('已将半签名 JSON 载入编辑器')
}

function bindSigningDraft(draft: TxJson) {
  const templates = new Map<string, UiInput>()
  convertImportedInputs(draft).forEach((original, index) => {
    const merged = inputs.value[index]
    if (original.scriptSig !== merged.scriptSig ||
        JSON.stringify(original.scriptSigItems) !== JSON.stringify(merged.scriptSigItems) ||
        JSON.stringify(original.witness) !== JSON.stringify(merged.witness)) {
      templates.set(merged.id, original)
    }
  })
  signing.value = { draft, templates }
}

function onUseScriptAddress(payload: {
  address: string
  scriptPubKey: string
  kind: 'P2SH' | 'P2WSH'
}) {
  const emptyIdx = scriptTarget.value
    ? outputs.value.findIndex(o => o.id === scriptTarget.value?.id)
    : outputs.value.findIndex(o =>
        o.mode === 'address' && !o.address.trim() && !o.scriptPubKey.trim() && !o.amount.trim(),
      )
  if (emptyIdx >= 0) {
    outputs.value = outputs.value.map((o, idx) =>
      idx === emptyIdx
        ? { ...o, mode: 'address', address: payload.address, scriptPubKey: payload.scriptPubKey }
        : o,
    )
  } else {
    outputs.value = [
      ...outputs.value,
      {
        id: newId(),
        mode: 'address',
        address: payload.address,
        opReturnEncoding: 'utf8',
        opReturnValue: '',
        scriptPubKey: payload.scriptPubKey,
        amount: '',
        isChange: false,
      },
    ]
  }
  notify(`已填入 ${payload.kind} 输出地址`)
}

function resetTx() {
  if (inputs.value.length > 0 || outputs.value.length > 0 || signedHex.value.trim()) {
    if (!window.confirm('确认清空当前交易草稿？')) return
  }
  clearEditor()
  if (saveDraft()) notify('已重置交易')
}

function clearEditor() {
  version.value = '2'
  targetFeeRate.value = '1'
  lockTime.value = '0'
  rbfEnabled.value = true
  inputs.value = []
  outputs.value = []
  signing.value = null
  signedHex.value = ''
  showJsonQr.value = false
}

const editor = computed(() => ({
  network: network.value, version: version.value, lockTime: lockTime.value,
  rbfEnabled: rbfEnabled.value, targetFeeRate: targetFeeRate.value,
  inputs: inputs.value, outputs: outputs.value, original: signing.value?.draft ?? null,
}))

let dirty = false
function saveDraft(): boolean {
  try {
    writeDraft(editor.value)
    dirty = false
    return true
  } catch {
    notify('草稿保存失败，请导出备份')
    return false
  }
}

function restoreDraft() {
  try {
    const d = readDraft(network.value)
    if (!d) return
    version.value = d.version
    lockTime.value = d.lockTime
    rbfEnabled.value = d.rbfEnabled
    targetFeeRate.value = d.targetFeeRate
    inputs.value = d.inputs
    outputs.value = d.outputs
    if (d.original) {
      try {
        const merged = built.value.txJson
        if (!merged) throw new Error('invalid transaction')
        verifySavedPartial(d.original, merged)
        bindSigningDraft(d.original)
      } catch {
        onImportJson({ txJson: d.original, append: false })
        notify('已存签名核验失败，已恢复合并前草稿')
        saveDraft()
        return
      }
    }
  } catch {
    clearEditor()
    notify('无法恢复本机草稿，请检查浏览器存储')
  }
}

// Persist even incomplete edits, after the signature rollback watcher has run.
restoreDraft()
watch(editor, () => { dirty = true }, { deep: true, flush: 'sync' })
watch(editor, () => { if (dirty) saveDraft() }, { deep: true, flush: 'post' })
function flushHidden() {
  if (document.hidden && dirty) saveDraft()
}
document.addEventListener('visibilitychange', flushHidden)
onBeforeUnmount(() => document.removeEventListener('visibilitychange', flushHidden))
</script>

<template>
  <div class="app-shell">
    <!-- Top Bar -->
    <header class="topbar">
      <div class="topbar-inner">
        <div class="topbar-row-primary">
          <div class="brand">
            <span>btcsigner</span>
            <span class="brand-tag">Web</span>
          </div>

          <div class="net-switch" role="group" aria-label="网络切换">
            <button
              :class="{ 'active-mainnet': network === 'mainnet' }"
              @click="switchNetwork('mainnet')"
            >
              Mainnet
            </button>
            <button
              :class="{ 'active-testnet4': network === 'testnet4' }"
              @click="switchNetwork('testnet4')"
            >
              Testnet4
            </button>
          </div>

          <button
            type="button"
            class="btn btn-sm mobile-api-toggle"
            :class="{
              'is-open': showMobileApi,
              'api-ok': !offlineMode && apiStatus === 'ok',
              'api-err': !offlineMode && (apiStatus === 'mismatch' || apiStatus === 'error'),
              'api-off': offlineMode,
            }"
            :aria-expanded="showMobileApi"
            @click="showMobileApi = !showMobileApi"
          >
            <span>{{
              offlineMode
                ? '离线'
                : apiStatus === 'ok'
                  ? 'API ✓'
                  : apiStatus === 'mismatch'
                    ? '跨网'
                    : apiStatus === 'error'
                      ? 'API !'
                      : 'API'
            }}</span>
            <svg
              class="mobile-api-chevron"
              viewBox="0 0 24 24"
              width="12"
              height="12"
              fill="none"
              stroke="currentColor"
              stroke-width="2.4"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <polyline points="6 9 12 15 18 9" />
            </svg>
          </button>
        </div>

        <div class="api-box" :class="{ 'mobile-open': showMobileApi }">
          <input
            v-model="apiBaseUrl"
            class="input input-sm mono"
            :disabled="offlineMode"
            title="Mempool / Esplora API Base URL（仅按需连接）"
            @change="apiStatus = 'idle'"
          />
          <button class="btn btn-sm" :disabled="offlineMode" @click="checkApi">检测</button>
          <button
            v-if="!offlineMode && normalizeBaseUrl(apiBaseUrl) !== DEFAULT_API_URLS[network]"
            class="btn btn-sm"
            @click="resetApiUrl"
          >
            默认
          </button>
        </div>

        <div class="topbar-actions">
          <button
            class="btn btn-sm"
            :class="offlineMode ? 'btn-primary' : ''"
            :title="offlineMode ? '已禁用所有外部 API 请求，点击恢复在线查询' : '点击切换为纯离线模式'"
            @click="toggleOfflineMode"
          >
            {{ offlineMode ? '离线模式 ✓' : '离线模式' }}
          </button>
          <span v-if="!offlineMode && apiStatus === 'ok'" class="badge badge-green desktop-api-badge" :title="apiStatusText">
            API ✓
          </span>
          <span v-else-if="!offlineMode && apiStatus === 'mismatch'" class="badge badge-red desktop-api-badge" :title="apiStatusText">
            API 跨网
          </span>
          <span v-else-if="!offlineMode && apiStatus === 'error'" class="badge badge-amber desktop-api-badge" :title="apiStatusText">
            API 离线
          </span>
          <button class="btn btn-sm" @click="openScriptAddr()">脚本构造</button>
          <button class="btn btn-sm" @click="showImportModal = true">导入</button>
          <button class="btn btn-sm" @click="resetTx">新建</button>
        </div>
      </div>

      <div v-if="network === 'testnet4'" class="net-strip testnet4">
        Testnet4 测试网
      </div>

      <nav class="mobile-jump-nav" aria-label="快捷跳转">
        <a href="#sec-inputs" @click.prevent="scrollToSection('sec-inputs')">
          输入<span v-if="inputs.length > 0" class="jump-count">{{ inputs.length }}</span>
        </a>
        <a href="#sec-outputs" @click.prevent="scrollToSection('sec-outputs')">
          输出<span v-if="outputs.length > 0" class="jump-count">{{ outputs.length }}</span>
        </a>
        <a href="#sec-overview" @click.prevent="scrollToSection('sec-overview')">概览</a>
        <a href="#sec-sign" @click.prevent="scrollToSection('sec-sign')">签名</a>
        <a href="#sec-verify" @click.prevent="scrollToSection('sec-verify')">核对</a>
      </nav>
    </header>

    <!-- Main 2-column Workspace -->
    <main class="workspace">
      <div class="col-left">
        <InputsSection
          id="sec-inputs"
          :key="network"
          v-model:inputs="inputs"
          v-model:rbf-enabled="rbfEnabled"
          v-model:version="version"
          v-model:lock-time="lockTime"
          :network="network"
          :api-base-url="apiBaseUrl"
          :offline-mode="offlineMode"
          :loaded-pubkeys="loadedPubkeys"
          @inspect="openScriptInspector"
          @notify="notify"
        />

        <OutputsSection
          id="sec-outputs"
          v-model:outputs="outputs"
          :network="network"
          :computed-change-sat="built.computedChangeSat"
          :change-error="built.changeError"
          @inspect="openScriptInspector"
          @open-script-addr="openScriptAddr"
        />
      </div>

      <aside class="col-right">
        <!-- 1. Standalone Transaction Overview Card -->
        <TxOverviewCard
          id="sec-overview"
          :report="built.report"
          :inputs="inputs"
          :outputs="outputs"
          @reorder="reorder"
          :target-fee-rate="targetFeeRate"
          :blocking-errors="built.blockingErrors"
          :warnings="built.warnings"
          @update:target-fee-rate="(v) => (targetFeeRate = v)"
          @inspect="openScriptInspector"
          @apply-fee-to-output="applyFeeToOutput"
          @set-change-output="setChangeOutput"
        />

        <!-- 2. Standalone Signing Card (Cold Export / Hot Sign only) -->
        <section id="sec-sign" class="card">
          <div class="tabs">
            <button :class="{ active: signTab === 'cold' }" @click="signTab = 'cold'">
              冷签导出
            </button>
            <button :class="{ active: signTab === 'hot' }" @click="signTab = 'hot'">
              网页热签
            </button>
          </div>

          <div class="card-body">
            <template v-if="signTab === 'cold'">
              <template v-if="built.txJson && built.report">
                <div class="mini-row" style="background: var(--surface-subtle)">
                  <div class="row" style="justify-content: space-between">
                    <span>
                      标准 JSON：<strong>{{ built.report.byteLen }} B</strong>
                    </span>
                    <span
                      class="badge"
                      :class="built.report.irChunkCount > 255 ? 'badge-red' : 'badge-blue'"
                    >
                      Pico IR ≈ {{ built.report.irChunkCount }} 包
                    </span>
                  </div>
                  <div style="font-size: 13px; color: var(--text-secondary)">SHA-256：</div>
                  <div class="mono" style="font-size: 13px">
                    <strong style="color: var(--primary)">{{ built.report.sha256.slice(0, 16) }}</strong>{{ built.report.sha256.slice(16) }}
                  </div>
                  <div v-if="built.report.irChunkCount > 255" class="muted" style="color: var(--danger)">
                    超过 Pico IR 上限（255 包 / 7905 字节），请改用离线 CLI 签名。
                  </div>
                </div>

                <div class="row cold-primary-actions">
                  <button class="btn btn-primary cold-copy-main" style="flex: 1" @click="copyMinifiedJson">
                    复制紧凑 JSON
                  </button>
                  <button class="btn" @click="downloadJson">下载 .json</button>
                  <button class="btn" @click="showJsonQr = !showJsonQr">
                    {{ showJsonQr ? '隐藏 QR' : '二维码' }}
                  </button>
                </div>

                <div class="row cold-secondary-actions">
                  <button class="btn btn-sm" @click="showPrettyJson = !showPrettyJson">
                    {{ showPrettyJson ? '收起 JSON 预览' : '预览格式化 JSON' }}
                  </button>
                  <button class="btn btn-sm" @click="copyPrettyJson">复制格式化</button>
                </div>

                <div v-if="showJsonQr" class="qr-box">
                  <div v-if="jsonQr.error" class="alert alert-warning" style="width: 100%">
                    {{ jsonQr.error }}
                  </div>
                  <div v-else v-html="jsonQr.svg" />
                </div>

                <pre v-if="showPrettyJson" class="code-box">{{ built.report.canonicalPretty }}</pre>
              </template>
              <div v-else class="muted">
                完善输入输出并通过校验后生成标准未签名 JSON。
              </div>
            </template>

            <template v-else>
              <HotSignPanel
                :tx-json="built.txJson"
                :network="network"
                :blocking-errors="built.blockingErrors"
                @signed="(hex) => (signedHex = hex)"
                @update-sighash="onUpdateInputSighash"
                @update-keys="(ks) => (loadedPubkeys = ks)"
                @load-partial-json="onLoadPartialJson"
                @notify="notify"
              />
            </template>
          </div>
        </section>

        <!-- 3. Standalone Verify & Broadcast Card -->
        <SignedTxVerifyPanel
          id="sec-verify"
          v-model="signedHex"
          :network="network"
          :api-base-url="apiBaseUrl"
          :offline-mode="offlineMode"
          :draft-tx-json="built.txJson"
          :signing-draft="signing?.draft ?? null"
          :has-draft="inputs.length > 0 || outputs.length > 0"
          @inspect="openScriptInspector"
          @load-partial-json="onLoadPartialJson"
          @notify="notify"
        />
      </aside>
    </main>

    <ImportModal
      :open="showImportModal"
      :network="network"
      :api-base-url="apiBaseUrl"
      :offline-mode="offlineMode"
      @close="showImportModal = false"
      @import-json="onImportJson"
      @import-signed-hex-for-verify="onImportSignedHexForVerify"
    />

    <ScriptAddressModal
      :open="showScriptAddrModal"
      :initial-hex="scriptTarget?.scriptPubKey"
      :network="network"
      :loaded-pubkeys="loadedPubkeys"
      @close="showScriptAddrModal = false"
      @use-address="onUseScriptAddress"
      @inspect="openScriptInspector"
      @notify="notify"
    />

    <ScriptInfoModal
      :open="scriptModal.open"
      :title="scriptModal.title"
      :script-hex="scriptModal.hex"
      :network="network"
      @close="scriptModal.open = false"
      @notify="notify"
    />

    <div v-if="toastMsg" class="toast">{{ toastMsg }}</div>
  </div>
</template>
