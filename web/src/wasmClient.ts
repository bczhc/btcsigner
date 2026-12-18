import init, {
  address_to_script,
  build_op_return_hex,
  build_op_return_utf8,
  decode_raw_tx_hex,
  estimate_tx_json,
  extract_prevout_from_tx_hex,
  inspect_script_hex,
  inspect_wifs_and_tx,
  render_qr_svg,
  script_to_p2sh_p2wsh,
  sign_partial_tx_json,
  sign_tx_json,
  validate_tx_json,
} from './wasm/btcsigner_wasm'
import type {
  AddressScriptResult,
  DecodedWithJson,
  DryRunReport,
  EstimateReport,
  HotSignResult,
  NetworkId,
  OpReturnResult,
  PartialSignResult,
  PrevoutResult,
  ScriptAddressResult,
  ScriptInspectResult,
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

export function decodeRawTxHex(txHex: string, network: NetworkId): DecodedWithJson {
  return JSON.parse(decode_raw_tx_hex(txHex, network))
}

export function validateTxJson(rawJson: string): TxJson {
  return JSON.parse(validate_tx_json(rawJson))
}

export function renderQrSvg(payload: string): string {
  return render_qr_svg(payload)
}
