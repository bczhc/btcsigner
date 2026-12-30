import type { EsploraUtxo, NetworkId } from './types'
import type { ParsedOutpoint } from './utils/format'
import { decodeRawTxHex, extractPrevoutFromTxHex } from './wasmClient'

export const DEFAULT_API_URLS: Record<NetworkId, string> = {
  mainnet: 'https://mempool.space/api',
  testnet4: 'https://mempool.space/testnet4/api',
}

const GENESIS_HASHES: Record<NetworkId, string> = {
  mainnet: '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
  testnet4: '00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043',
}

export function explorerTxUrl(network: NetworkId, txid: string): string {
  return network === 'testnet4'
    ? `https://mempool.space/testnet4/tx/${txid}`
    : `https://mempool.space/tx/${txid}`
}

export function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, '')
}

async function fetchText(url: string, init?: RequestInit): Promise<string> {
  const resp = await fetch(url, init)
  const text = await resp.text()
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}: ${text.slice(0, 200)}`)
  }
  return text.trim()
}

export async function verifyApiNetwork(
  baseUrl: string,
  expected: NetworkId,
): Promise<{ ok: boolean; detectedNetwork: NetworkId | 'unknown' }> {
  const base = normalizeBaseUrl(baseUrl)
  const hash = (await fetchText(`${base}/block-height/0`)).toLowerCase()
  let detectedNetwork: NetworkId | 'unknown' = 'unknown'
  if (hash === GENESIS_HASHES.mainnet) detectedNetwork = 'mainnet'
  else if (hash === GENESIS_HASHES.testnet4) detectedNetwork = 'testnet4'
  return {
    ok: hash === GENESIS_HASHES[expected],
    detectedNetwork,
  }
}

async function fetchTxHex(baseUrl: string, txid: string): Promise<string> {
  if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error('无效的 txid')
  return fetchText(`${normalizeBaseUrl(baseUrl)}/tx/${txid}/hex`)
}

function checkTxid(expected: string, actual: string) {
  if (actual !== expected) throw new Error(`API 返回的交易 txid 不匹配 (${actual})`)
}

export async function fetchVerifiedTx(baseUrl: string, network: NetworkId, txid: string) {
  const rawHex = await fetchTxHex(baseUrl, txid)
  const { decoded, txJson } = decodeRawTxHex(rawHex, network)
  checkTxid(txid, decoded.txid)
  return { rawHex, txJson }
}

// Only the raw parent transaction binds the amount and script to the requested outpoint.
// Fetch each parent once per operation and preserve the caller's input order.
export async function fetchVerifiedPrevouts(baseUrl: string, network: NetworkId, entries: ParsedOutpoint[]) {
  const parents = new Map<string, Promise<string>>()
  return Promise.all(entries.map(async ({ txid, vout }) => {
    if (!Number.isInteger(vout) || vout < 0 || vout > 0xffffffff) throw new Error('无效的 vout')
    const hex = parents.get(txid) ?? fetchTxHex(baseUrl, txid)
    parents.set(txid, hex)
    const prev = extractPrevoutFromTxHex(await hex, vout, network)
    checkTxid(txid, prev.txid)
    if (!Number.isSafeInteger(prev.amount)) throw new Error('无效的前序输出金额')
    return prev
  }))
}

export async function fetchAddressUtxos(baseUrl: string, address: string): Promise<EsploraUtxo[]> {
  const base = normalizeBaseUrl(baseUrl)
  const text = await fetchText(`${base}/address/${encodeURIComponent(address.trim())}/utxo`)
  return JSON.parse(text) as EsploraUtxo[]
}

export async function broadcastTxHex(baseUrl: string, rawHex: string): Promise<string> {
  const base = normalizeBaseUrl(baseUrl)
  return fetchText(`${base}/tx`, {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain' },
    body: rawHex.replace(/\s+/g, ''),
  })
}
