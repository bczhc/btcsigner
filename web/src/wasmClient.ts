import init, {
  address_to_script,
  apply_sig_patch_to_tx_json,
  audit_signed_tx,
  build_op_return_hex,
  build_op_return_utf8,
  compile_script_steps,
  decode_raw_tx_hex,
  estimate_tx_json,
  extract_prevout_from_tx_hex,
  format_script_steps,
  inspect_script_hex,
  inspect_wifs_and_tx,
  list_script_opcodes,
  parse_and_compile_script_text,
  render_qr_svg,
  script_to_p2sh_p2wsh,
  sign_partial_tx_json,
  sign_tx_json,
  validate_tx_json,
  verify_saved_partial,
} from './wasm/btcsigner_wasm'
import type {
  AddressScriptResult,
  ApplyPatchResult,
  BuiltScriptResult,
  DecodedWithJson,
  DryRunReport,
  EstimateReport,
  HotSignResult,
  NetworkId,
  OpReturnResult,
  OpcodeInfo,
  ParsedTextResult,
  PartialSignResult,
  PrevoutResult,
  ScriptAddressResult,
  ScriptInspectResult,
  ScriptStep,
  TxJson,
} from './types'

let ready = false

export async function initWasm(): Promise<void> {
  if (!ready) {
    await init()
    ready = true
  }
}

export function addressToScript(addr: string, network: NetworkId): AddressScriptResult {
  return JSON.parse(address_to_script(addr, network))
}

export function inspectScriptHex(scriptHex: string, network: NetworkId): ScriptInspectResult {
  return JSON.parse(inspect_script_hex(scriptHex, network))
}

export function scriptToP2shP2wsh(scriptHex: string, network: NetworkId): ScriptAddressResult {
  return JSON.parse(script_to_p2sh_p2wsh(scriptHex, network))
}

export function buildOpReturnUtf8(text: string): OpReturnResult {
  return JSON.parse(build_op_return_utf8(text))
}

export function buildOpReturnHex(hexData: string): OpReturnResult {
  return JSON.parse(build_op_return_hex(hexData))
}

export function extractPrevoutFromTxHex(
  txHex: string,
  vout: number,
  network: NetworkId,
): PrevoutResult {
  return JSON.parse(extract_prevout_from_tx_hex(txHex, vout, network))
}

export function estimateTxJson(txJson: TxJson, network: NetworkId): EstimateReport {
  return JSON.parse(estimate_tx_json(JSON.stringify(txJson), network))
}

export function inspectWifsAndTx(
  txJson: TxJson,
  wifs: string[],
  network: NetworkId,
): DryRunReport {
  return JSON.parse(inspect_wifs_and_tx(JSON.stringify(txJson), JSON.stringify(wifs), network))
}

export function signTxJson(
  txJson: TxJson,
  wifs: string[],
  network: NetworkId,
  sighashCodes: number[],
  allowPartial: boolean,
): HotSignResult {
  return JSON.parse(
    sign_tx_json(
      JSON.stringify(txJson),
      JSON.stringify(wifs),
      network,
      JSON.stringify(sighashCodes),
      allowPartial,
    ),
  )
}

export function signPartialTxJson(
  txJson: TxJson,
  wifs: string[],
  network: NetworkId,
  sighashCodes: number[],
): PartialSignResult {
  return JSON.parse(
    sign_partial_tx_json(
      JSON.stringify(txJson),
      JSON.stringify(wifs),
      network,
      JSON.stringify(sighashCodes),
    ),
  )
}

export function applySigPatchToTxJson(
  txJson: TxJson,
  patchText: string,
  network: NetworkId,
): ApplyPatchResult {
  return JSON.parse(apply_sig_patch_to_tx_json(JSON.stringify(txJson), patchText, network))
}

export function verifySavedPartial(original: TxJson, saved: TxJson) {
  verify_saved_partial(JSON.stringify(original), JSON.stringify(saved))
}

export function auditSignedTx(draft: TxJson, hex: string): string[] {
  return JSON.parse(audit_signed_tx(JSON.stringify(draft), hex))
}

export function decodeRawTxHex(txHex: string, network: NetworkId): DecodedWithJson {
  return JSON.parse(decode_raw_tx_hex(txHex, network))
}

export function validateTxJson(rawJson: string): TxJson {
  return JSON.parse(validate_tx_json(rawJson))
}

export function renderQrSvg(payload: string): string {
  return render_qr_svg(payload)
}

export function listScriptOpcodes(): OpcodeInfo[] {
  return JSON.parse(list_script_opcodes())
}

export function compileScriptSteps(steps: ScriptStep[], network: NetworkId): BuiltScriptResult {
  return JSON.parse(compile_script_steps(JSON.stringify(steps), network))
}

export function formatScriptSteps(steps: ScriptStep[]): string {
  return format_script_steps(JSON.stringify(steps))
}

export function parseAndCompileScriptText(text: string, network: NetworkId): ParsedTextResult {
  return JSON.parse(parse_and_compile_script_text(text, network))
}
