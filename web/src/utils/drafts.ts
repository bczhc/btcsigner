import type { NetworkId, TxJson, UiInput, UiOutput } from '../types'
import { validateTxJson } from '../wasmClient'

export type SaveMode = 'session' | 'local' | 'off'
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

export const preference = 'btcsigner_draft_mode'
const key = (network: NetworkId) => 'btcsigner_draft_v1_' + network
const storage = (mode: Exclude<SaveMode, 'off'>) => mode === 'local' ? localStorage : sessionStorage

export function loadMode(): SaveMode {
  let mode: string | null
  try { mode = localStorage.getItem(preference) } catch { return 'session' }
  return mode === 'local' || mode === 'off' ? mode : 'session'
}

export function clearSessionDrafts() {
  sessionStorage.removeItem(key('mainnet'))
  sessionStorage.removeItem(key('testnet4'))
}

export function changeMode(previous: SaveMode, next: SaveMode) {
  const names = [key('mainnet'), key('testnet4')]
  // Copy both drafts before removing the source if storage is full.
  for (const name of names) {
    const raw = previous === 'off' ? null : storage(previous).getItem(name)
    if (next !== 'off' && raw) storage(next).setItem(name, raw)
  }
  localStorage.setItem(preference, next)
  for (const name of names) {
    if (next !== 'session') sessionStorage.removeItem(name)
    if (next !== 'local') localStorage.removeItem(name)
  }
}

export function writeDraft(mode: SaveMode, draft: Draft): boolean {
  if (mode === 'off') return false
  const name = key(draft.network)
  if (!draft.inputs.length && !draft.outputs.length && draft.version === '2' &&
      draft.lockTime === '0' && draft.rbfEnabled && draft.targetFeeRate === '1') {
    storage(mode).removeItem(name)
    return false
  }
  // Only editor fields. Never include the hot wallet, broadcast form or API state.
  storage(mode).setItem(name, JSON.stringify({
    ...draft,
    inputs: draft.inputs.map(({ fetching, fetchError, ...fields }) => fields),
  }))
  return true
}

function strings(items: unknown): boolean {
  return Array.isArray(items) && items.every(item => typeof item === 'string')
}

// An unfinished form need not be a valid transaction. Check its shape before
// exposing it to Vue, then let the normal builder validate the transaction.
export function readDraft(mode: SaveMode, network: NetworkId): Draft | null {
  if (mode === 'off') return null
  const raw = storage(mode).getItem(key(network))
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
