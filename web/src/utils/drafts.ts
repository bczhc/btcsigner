import type { NetworkId, TxJson, UiInput, UiOutput } from '../types'
import { validateTxJson } from '../wasmClient'

export interface Draft {
  network: NetworkId
  version: string
  lockTime: string
  rbfEnabled: boolean
  targetFeeRate: string
  inputs: UiInput[]
  outputs: UiOutput[]
  original: TxJson | null
}

const key = (network: NetworkId) => 'btcsigner_draft_v1_' + network

export function writeDraft(draft: Draft) {
  const name = key(draft.network)
  if (!draft.inputs.length && !draft.outputs.length && draft.version === '2' &&
      draft.lockTime === '0' && draft.rbfEnabled && draft.targetFeeRate === '1') {
    localStorage.removeItem(name)
    return
  }
  // Only editor fields. Never include the hot wallet, broadcast form or API state.
  localStorage.setItem(name, JSON.stringify({
    ...draft,
    inputs: draft.inputs.map(({ fetching, fetchError, ...fields }) => fields),
  }))
}

function strings(items: unknown): boolean {
  return Array.isArray(items) && items.every(item => typeof item === 'string')
}

// An unfinished form need not be a valid transaction. Check its shape before
// exposing it to Vue, then let the normal builder validate the transaction.
export function readDraft(network: NetworkId): Draft | null {
  const name = key(network)
  const saved = localStorage.getItem(name)
  // Migrate the previous tab-only format once. The local copy takes priority.
  const legacy = sessionStorage.getItem(name)
  if (legacy) {
    if (!saved) localStorage.setItem(name, legacy)
    sessionStorage.removeItem(name)
  }
  const raw = saved ?? legacy
  if (!raw) return null
  const d: Draft = JSON.parse(raw)
  if (d.network !== network || !strings([d.version, d.lockTime, d.targetFeeRate]) ||
      typeof d.rbfEnabled !== 'boolean' || !Array.isArray(d.inputs) || !Array.isArray(d.outputs) ||
      !d.inputs.every(i => strings([i.id, i.outpointTxId, i.outpointIndex, i.sequence,
        i.prevScriptPubKey, i.prevAmount, i.scriptSig]) && strings(i.witness) && strings(i.scriptSigItems) &&
        (i.sighash === null || Number.isInteger(i.sighash)) && typeof i.showAdvanced === 'boolean' &&
        ['sign', 'custom'].includes(i.mode) && ['items', 'raw'].includes(i.scriptSigMode)) ||
      !d.outputs.every(o => strings([o.id, o.address, o.opReturnValue, o.scriptPubKey, o.amount]) &&
        ['address', 'script', 'op_return'].includes(o.mode) && ['utf8', 'hex'].includes(o.opReturnEncoding) &&
        typeof o.isChange === 'boolean') || d.outputs.filter(o => o.isChange).length > 1 ||
      new Set([...d.inputs, ...d.outputs].map(o => o.id)).size !== d.inputs.length + d.outputs.length) {
    throw new Error('invalid draft')
  }
  if (d.original !== null) d.original = validateTxJson(JSON.stringify(d.original))
  return d
}
