import type { EsploraUtxo, NetworkId } from './types'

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
): Promise<{ ok: boolean; actualHash: string; detectedNetwork: NetworkId | 'unknown' }> {
  const base = normalizeBaseUrl(baseUrl)
  const hash = (await fetchText(`${base}/block-height/0`)).toLowerCase()
  let detectedNetwork: NetworkId | 'unknown' = 'unknown'
  if (hash === GENESIS_HASHES.mainnet) detectedNetwork = 'mainnet'
  else if (hash === GENESIS_HASHES.testnet4) detectedNetwork = 'testnet4'
  return {
    ok: hash === GENESIS_HASHES[expected],
    actualHash: hash,
    detectedNetwork,
  }
}

export interface EsploraTxInfo {
  txid: string
  vin: Array<{
    txid?: string
    vout?: number
    prevout?: {
      scriptpubkey?: string
      value?: number
    } | null
  }>
}

export async function fetchTxHex(baseUrl: string, txid: string): Promise<string> {
  const base = normalizeBaseUrl(baseUrl)
  return fetchText(`${base}/tx/${txid.trim()}/hex`)
}

export async function fetchTxInfo(baseUrl: string, txid: string): Promise<EsploraTxInfo> {
  const base = normalizeBaseUrl(baseUrl)
  const text = await fetchText(`${base}/tx/${txid.trim()}`)
  return JSON.parse(text) as EsploraTxInfo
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
