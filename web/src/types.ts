export type NetworkId = 'mainnet' | 'testnet4'

export type InputMode = 'sign' | 'custom'
export type ScriptSigEditMode = 'items' | 'raw'
export type OutputMode = 'address' | 'op_return' | 'script'
export type OpReturnEncoding = 'utf8' | 'hex'

export type ScriptKind =
  | 'P2WPKH'
  | 'P2PKH'
  | 'P2PK'
  | 'P2SH'
  | 'P2WSH'
  | 'P2TR'
  | 'P2A'
  | 'OPRETURN'
  | 'UNKNOWN'

export interface TxInJson {
  outpointTxId: string
  outpointIndex: number
  sequence: number
  scriptSig: string
  scriptSigItems?: string[]
  witness: string[]
  prevScriptPubKey?: string
  prevAmount?: number
  sighash?: number
}

export interface TxOutJson {
  amount: number
  scriptPubKey: string
}

export interface TxJson {
  version: number
  lockTime: number
  in: TxInJson[]
  out: TxOutJson[]
}

export interface UiInput {
  id: string
  mode: InputMode
  outpointTxId: string
  outpointIndex: string
  sequence: string
  prevScriptPubKey: string
  prevAmount: string
  /** null => auto default (0x00 for P2TR, 0x01 for P2WPKH/P2PKH) */
  sighash: number | null
  scriptSig: string
  scriptSigItems: string[]
  scriptSigMode: ScriptSigEditMode
  witness: string[]
  showAdvanced: boolean
  fetching?: boolean
  fetchError?: string
}

export interface UiOutput {
  id: string
  mode: OutputMode
  address: string
  opReturnEncoding: OpReturnEncoding
  opReturnValue: string
  scriptPubKey: string
  amount: string
  isChange: boolean
}

export interface AddressScriptResult {
  scriptPubKey: string
  kind: ScriptKind
  kindName: string
  dustLimit: number
  address: string
}

export interface ScriptInspectResult {
  kind: ScriptKind
  kindName: string
  address: string | null
  asm: string
  opReturnHex: string | null
  opReturnUtf8: string | null
  utf8Preview: string | null
  byteLen: number
  dustLimit: number
}

export interface ScriptAddressResult {
  byteLen: number
  asm: string
  p2shAddress: string
  p2shScriptPubKey: string
  p2shExceeds520: boolean
  p2wshAddress: string
  p2wshScriptPubKey: string
  p2wshExceeds3600: boolean
}

export interface OpcodeInfo {
  name: string
  byte: number
  hex: string
  aliases: string[]
}

export type ScriptStep =
  | { op: 'push_opcode'; opcode: string }
  | { op: 'push_slice_hex'; hex: string }
  | { op: 'push_slice_utf8'; text: string }
  | { op: 'push_int'; value: number }

export interface BuiltScriptResult {
  scriptHex: string
  byteLen: number
  asm: string
  stepBytes: string[]
  p2shAddress: string | null
  p2shScriptPubKey: string | null
  p2shExceeds520: boolean
  p2wshAddress: string | null
  p2wshScriptPubKey: string | null
  p2wshExceeds3600: boolean
}

export interface ParsedTextResult {
  steps: ScriptStep[]
  built: BuiltScriptResult
}

export interface OpReturnResult {
  scriptPubKey: string
  dataLen: number
  asm: string
  exceedsStandard80: boolean
}

export interface PrevoutResult {
  txid: string
  vout: number
  amount: number
  scriptPubKey: string
  kind: ScriptKind
  kindName: string
  address: string | null
}

export interface TxEstimate {
  baseSize: number
  witnessSize: number
  totalSize: number
  weight: number
  vsize: number
  isSegwit: boolean
  hasUnknownInputWeight: boolean
  totalIn: number
  totalOut: number
  allInputsHaveAmount: boolean
  fee: number | null
  outputExceedsInput: boolean
  feeRateSatVb: number | null
  inputWeights: number[]
}

export interface InputOverview {
  index: number
  outpoint: string
  passthrough: boolean
  templateSlots: number
  nonAllSighashes: number[]
  kind: ScriptKind | null
  kindName: string | null
  address: string | null
  amount: number | null
  scriptPubKey: string | null
  sighash: number | null
  weight: number
}

export interface OutputCheck {
  index: number
  amount: number
  scriptPubKey: string
  kind: ScriptKind
  kindName: string
  address: string | null
  dustLimit: number
  isDust: boolean
  opReturnDataLen: number | null
  opReturnUtf8: string | null
  opReturnHex: string | null
}

export interface EstimateReport {
  estimate: TxEstimate
  inputs: InputOverview[]
  outputs: OutputCheck[]
  canonicalMinified: string
  canonicalPretty: string
  byteLen: number
  sha256: string
  irChunkCount: number
}

export interface KeyLineStatus {
  lineIndex: number
  keyIndex: number | null
  valid: boolean
  compressed: boolean | null
  pubkeyHex: string | null
  compressedPubkeyHex: string | null
  p2wpkh: string | null
  p2tr: string | null
  p2pkh: string | null
  error: string | null
}

export interface LoadedPubkeyOption {
  keyIndex: number
  pubkeyHex: string
  compressedPubkeyHex: string
  compressed: boolean
}

export type SignableInputType =
  | 'P2WPKH'
  | 'P2PKH'
  | 'P2TR'
  | 'P2WSH'
  | 'P2SH'
  | 'P2SH-P2WSH'
  | 'P2SH-P2WPKH'

export interface SigSlotInspection {
  slotIndex: number
  location: 'witness' | 'scriptSig'
  pubkey: string
  sighash: number
  sighashSymbol: string
  keyIndex: number | null
}

export type InputMatchStatus =
  | {
      state: 'signable'
      inputType: SignableInputType
      keyIndex: number
      address: string
      slots?: SigSlotInspection[]
    }
  | {
      state: 'partialKey'
      inputType: SignableInputType
      address: string | null
      slots: SigSlotInspection[]
    }
  | {
      state: 'missingKey'
      inputType: SignableInputType
      address: string | null
      slots?: SigSlotInspection[]
    }
  | { state: 'satisfied' }
  | { state: 'unsupported'; scriptKind: ScriptKind; address: string | null }
  | { state: 'invalidScript'; error: string }

export interface InputInspection {
  index: number
  prevout: string
  amount: number | null
  sighash: number
  status: InputMatchStatus
}

export interface DryRunSummary {
  signable: number
  partialKey: number
  missingKey: number
  satisfied: number
  unsupported: number
  invalidScript: number
}

export interface DryRunReport {
  keys: KeyLineStatus[]
  inputs: InputInspection[]
  summary: DryRunSummary
}

export interface ApplyPatchResult {
  txJson: TxJson
  appliedEntries: number
  remainingSlots: number
  remainingInputs: number
  complete: boolean
  signedHex: string | null
  txid: string | null
  decoded: DecodedTx | null
}

export interface DecodedInput {
  index: number
  txid: string
  vout: number
  sequence: number
  rbf: boolean
  scriptSig: string
  scriptSigAsm: string
  witness: string[]
  hasSignatureData: boolean
}

export interface DecodedOutput {
  index: number
  amount: number
  scriptPubKey: string
  scriptKind: ScriptKind
  scriptKindName: string
  address: string | null
  asm: string
  opReturnHex: string | null
  opReturnUtf8: string | null
}

export interface DecodedTx {
  txid: string
  wtxid: string
  version: number
  lockTime: number
  size: number
  baseSize: number
  witnessSize: number
  weight: number
  vsize: number
  isSegwit: boolean
  totalOut: number
  inputs: DecodedInput[]
  outputs: DecodedOutput[]
}

export interface DecodedWithJson {
  decoded: DecodedTx
  txJson: TxJson
}

export interface SignResultItem {
  index: number
  keyIndex: number
  inputType: SignableInputType
  address: string
  amount: number | null
  sighashType: number
}

export interface SignOutcome {
  signed: SignResultItem[]
  kept: number[]
  unrecognized: number[]
}

export interface HotSignResult {
  signedHex: string
  txid: string
  wtxid: string
  outcome: SignOutcome
  decoded: DecodedTx
}

export interface PartialSignResult {
  txJson: TxJson
  minifiedJson: string
  prettyJson: string
  signedSlots: number
  remainingSlots: number
  signedInputs: number
  remainingInputs: number
  complete: boolean
}

export interface EsploraUtxo {
  txid: string
  vout: number
  value: number
  status: {
    confirmed: boolean
    block_height?: number
    block_time?: number
  }
}
