// Runs the production bundle with only loopback traffic. Uses public demo keys.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, before, after } from 'node:test'
import { chromium } from 'playwright'
import { preview } from 'vite'

import { buildTools, cliHex, fixture, signOnPico, wifs } from './pico.mjs'

const GENESIS_MAINNET = '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'
const GENESIS_TESTNET4 = '00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043'

const hotA = [wifs[0], wifs[2], wifs[3]].join('\n')
// Fixed txids computed from non-witness serialization independently of the signing core.
const basicTxid = '548132c0f372c0cf271014a9d732a04fd37c4f3f21a556b46a076ec006ef21b3'
const parentTxid = '5cdde0782aa7ca4c2b4acb15a5e56157ac261c28bc875103abbb86e2256c9617'
const parentHex = '0200000001' + '11'.repeat(32) +
  '0000000000fdffffff0100e1f50500000000160014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e200000000'

const scratch = mkdtempSync(join(tmpdir(), 'btcsigner-test-'))
const errors = []
const mockEsplora = {
  genesis: GENESIS_MAINNET,
  txHex: new Map(),
  broadcastReply: basicTxid,
  addressUtxos: new Map(),
  broadcasts: [],
  broadcastError: '',
  requestCount: 0,
}
let server, mockServer, browser, page, origin, mockOrigin
before(async () => {
  buildTools()
  mockServer = createServer((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*')
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type')
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return }
    mockEsplora.requestCount += 1
    const url = req.url || ''
    if (req.method === 'GET' && url === '/block-height/0') {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end(mockEsplora.genesis)
      return
    }
    const txHexMatch = url.match(/^\/tx\/([0-9a-f]{64})\/hex$/)
    if (req.method === 'GET' && txHexMatch) {
      const hex = mockEsplora.txHex.get(txHexMatch[1])
      if (hex) {
        res.writeHead(200, { 'Content-Type': 'text/plain' })
        res.end(hex)
      } else {
        res.writeHead(404, { 'Content-Type': 'text/plain' })
        res.end('tx not found')
      }
      return
    }
    const utxoMatch = url.match(/^\/address\/([^/]+)\/utxo$/)
    if (req.method === 'GET' && utxoMatch) {
      const list = mockEsplora.addressUtxos.get(decodeURIComponent(utxoMatch[1])) ?? []
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(list))
      return
    }
    if (req.method === 'POST' && url === '/tx') {
      let body = ''
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        if (mockEsplora.broadcastError) {
          res.writeHead(400, { 'Content-Type': 'text/plain' })
          res.end(mockEsplora.broadcastError)
          return
        }
        mockEsplora.broadcasts.push(body.trim())
        res.writeHead(200, { 'Content-Type': 'text/plain' })
        res.end(mockEsplora.broadcastReply)
      })
      return
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' })
    res.end('not found')
  })
  await new Promise(resolve => mockServer.listen(0, '127.0.0.1', resolve))
  mockOrigin = 'http://127.0.0.1:' + mockServer.address().port
  server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
  origin = 'http://127.0.0.1:' + server.httpServer.address().port
  const executablePath = process.env.CHROMIUM_PATH || (existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined)
  browser = await chromium.launch({ headless: true, executablePath })
  page = await (await browser.newContext()).newPage()
  page.setDefaultTimeout(7000)
  page.on('pageerror', e => errors.push(e.message))
  await page.context().route('**/*', route => {
    const url = new URL(route.request().url())
    if (url.origin === origin || url.origin === mockOrigin) return route.continue()
    errors.push('unexpected external request: ' + url.origin)
    return route.abort()
  })
})
after(async () => {
  await browser?.close()
  await server?.close()
  await new Promise(resolve => mockServer?.close(resolve))
  rmSync(scratch, { recursive: true, force: true })
  assert.deepEqual(errors, [])
})

const button = name => page.getByRole('button', { name, exact: true })
const raw = () => page.locator('.col-right textarea[rows="4"]')
async function load(tx, network = 'Mainnet') {
  await page.goto(origin)
  await button(network).click()
  await button('导入').click()
  await page.locator('.modal-card textarea').fill(JSON.stringify(tx))
  await button('替换当前').click()
  return exported()
}

async function exported() {
  const preview = page.locator('.col-right pre.code-box')
  if (!await preview.isVisible()) await button('预览格式化 JSON').click()
  return JSON.parse(await preview.innerText())
}

test('OP_RETURN survives JSON import, including noncanonical and multiple pushes', async () => {
  const tx = fixture('01_basic')
  const scripts = ['6a', '6a00', '6a51', '6a01410142', '6a4c0141', '6a02ffff', '6a01ff', '6a04f09f9880']
  tx.out = [tx.out[0], ...scripts.map(scriptPubKey => ({ amount: 0, scriptPubKey }))]
  const exported = await load(tx)
  assert.deepEqual(exported.out, tx.out)
  assert.equal(await page.locator('button:enabled').filter({ hasText: /^设为找零$/ }).count(), 1)
})

test('Testnet4 P2A is a valid address and cannot be used as change', async () => {
  const tx = fixture('01_basic')
  assert.deepEqual((await load(tx, 'Testnet4')).out, tx.out)
  const addresses = await page.locator('.field').filter({ hasText: '收款地址（testnet4）' }).locator('input').evaluateAll(nodes => nodes.map(n => n.value))
  assert.ok(addresses.includes('tb1pfees9rn5nz'))
  assert.equal(await page.locator('button:enabled').filter({ hasText: /^设为找零$/ }).count(), 2)
})

test('WASM hot signs P2WPKH, P2TR and P2PKH, detects mismatched hex', async () => {
  const tx = fixture('04_multi_in')
  await load(tx)
  await button('网页热签').click()
  const wif = hotA
  await page.locator('textarea[autocomplete="off"]').fill(wif)
  await button('一键热签所有可签输入').click()
  await page.getByText(/与草稿一致/).waitFor()
  const hex = await raw().inputValue()
  assert.match(hex, /^02000000/)
  const broadcast = button('一键广播到 mainnet')
  assert.ok(await broadcast.isEnabled())
  for (const [name, changed] of [
    ['version', '01000000' + hex.slice(8)],
    ['sequence', hex.replace('fdffffff', 'feffffff')],
    ['lockTime', hex.slice(0, -8) + '01000000'],
  ]) {
    await raw().fill(changed)
    await page.locator('.col-right .alert-danger').filter({ hasText: name }).waitFor()
    assert.ok(await broadcast.isDisabled())
  }
  await raw().fill(hex)
  await page.getByText(/与草稿一致/).waitFor()
  assert.ok(await broadcast.isEnabled())
  await page.locator('.field').filter({ hasText: '金额 (sat)' }).locator('input').first().fill('invalid')
  assert.equal(await raw().inputValue(), '')
  await raw().fill(hex)
  await page.getByText(/当前草稿有错误/).waitFor()
  assert.ok(await broadcast.isDisabled())
})

async function merge(patch) {
  await raw().fill(patch)
  await button('合并签名补丁到当前草稿').click()
}

async function checkFinal(expected, network = 'mainnet') {
  await page.getByText(/与草稿一致/).waitFor()
  assert.equal((await raw().inputValue()).toLowerCase(), expected)
  assert.ok(await button('一键广播到 ' + network).isEnabled())
}

async function fullRoundTrip(original, options = {}) {
  const expected = cliHex(original, options.network)
  const network = options.network ?? 'mainnet'
  const tx = await load(original, network === 'testnet4' ? 'Testnet4' : 'Mainnet')
  const hex = signOnPico(scratch, tx, {
    ...options, mode: 'full', pages: Math.ceil(expected.length / 200),
  })
  await raw().fill(hex)
  await checkFinal(expected, network)
}

test('Testnet4 P2WPKH → four outputs including P2A and OP_RETURN → multi-page BTC1', async () => {
  const tx = fixture('01_basic')
  tx.in[0].prevScriptPubKey = tx.out[1].scriptPubKey = '0014d0c4a3ef09e997b6e99e397e518fe3e41a118ca1'
  await fullRoundTrip(tx, { network: 'testnet4', resend: true })
})

test('one key fills two P2WSH slots and switches FULL to PATCH on the device', async () => {
  const tx = await load(fixture('02_multisig_2sig'))
  await merge(signOnPico(scratch, tx, { mode: 'switch-to-patch', pages: 2 }))
  await checkFinal(cliHex(tx))
})

test('editing an output after a patch restores signing mode and accepts the new signed tx', async () => {
  const tx = await load(fixture('01_basic'))
  await merge(signOnPico(scratch, tx, { mode: 'switch-to-patch', pages: 2 }))
  const first = cliHex(tx)
  await checkFinal(first)
  tx.out[0].amount -= 1
  await page.locator('.field').filter({ hasText: '金额 (sat)' }).locator('input').first()
    .fill(String(tx.out[0].amount))
  assert.equal(await raw().inputValue(), '')
  assert.deepEqual(await exported(), tx)
  await raw().fill(first)
  await page.locator('.col-right .alert-danger').filter({ hasText: 'out[0].amount' }).waitFor()
  assert.ok(await button('一键广播到 mainnet').isDisabled())
  const second = cliHex(tx)
  await raw().fill(second)
  await checkFinal(second)
})

test('same skeleton still checks the original signing policy after filling a literal witness', async () => {
  const tx = await load(fixture('01_basic'))
  await merge(signOnPico(scratch, tx, { mode: 'switch-to-patch', pages: 2 }))
  const hex = cliHex(tx)
  await checkFinal(hex)
  const sig = (await exported()).in[0].witness[0]
  const altered = sig.slice(0, -2) + '02'
  await page.locator('.stack-hex-row input').first().fill(altered)
  assert.equal((await exported()).in[0].witness[0], altered)
  await raw().fill(hex.replace(sig, altered))
  await page.locator('.col-right .alert-danger').filter({ hasText: '合并前草稿' }).waitFor()
  assert.ok(await button('一键广播到 mainnet').isDisabled())
})

test('network switch discards a partial signature and restores the multisig template', async () => {
  const tx = await load(fixture('03_multisig_partial'))
  await merge(signOnPico(scratch, tx))
  await page.getByText(/多签合并进度/).waitFor()
  assert.match((await exported()).in[0].witness[1], /^30/)
  await raw().fill('abcd')
  await button('Testnet4').click()
  assert.equal(await raw().inputValue(), '')
  assert.equal(await page.getByText(/多签合并进度/).count(), 0)
  await button('Mainnet').click()
  assert.deepEqual(await exported(), tx)
})

test('appending another transaction drops merged witness and scriptSig but keeps both drafts', async () => {
  const tx = await load(fixture('04_multi_in'))
  await merge(signOnPico(scratch, tx, { mode: 'switch-to-patch', pages: 4 }))
  await checkFinal(cliHex(tx))
  const extra = fixture('01_basic')
  extra.in[0].outpointTxId = '99'.repeat(32)
  await button('导入').click()
  await page.locator('.modal-card textarea').fill(JSON.stringify(extra))
  await button('追加到当前').click()
  assert.equal(await raw().inputValue(), '')
  const combined = await exported()
  assert.deepEqual(combined.in, [...tx.in, ...extra.in])
  assert.deepEqual(combined.out, [...tx.out, ...extra.out])
})

test('deleting an input rolls back a hot partial by input identity and preserves passthrough data', async () => {
  const tx = fixture('05_mixed_partial')
  const passthrough = {
    outpointTxId: '77'.repeat(32), outpointIndex: 0, sequence: 0xffffffff,
    prevAmount: 240, prevScriptPubKey: '51', scriptSig: '0151', witness: ['', 'abcd'],
  }
  tx.in.unshift(passthrough)
  tx.in.push({ ...passthrough, outpointIndex: 1 })
  const original = await load(tx)
  await hotKey()
  await button('导出半签名 JSON').click()
  await button('载入编辑器').click()
  await button('冷签导出').click()
  assert.match((await exported()).in[3].witness[1], /^30/)
  await button('删除').first().click()
  assert.deepEqual((await exported()).in, original.in.slice(1))
})

test('changing prevAmount removes an old signature even when raw transaction fields stay the same', async () => {
  const tx = await load(fixture('01_basic'))
  await merge(signOnPico(scratch, tx, { mode: 'switch-to-patch', pages: 2 }))
  const old = cliHex(tx)
  await checkFinal(old)
  tx.in[0].prevAmount += 1
  await page.locator('.field').filter({ hasText: 'PrevAmount (sat)' }).locator('input').first()
    .fill(String(tx.in[0].prevAmount))
  assert.equal(await raw().inputValue(), '')
  assert.deepEqual(await exported(), tx)
  await raw().fill(old)
  assert.ok(await button('一键广播到 mainnet').isDisabled())
  const fresh = cliHex(tx)
  await raw().fill(fresh)
  await checkFinal(fresh)
})

test('two Picos, NEC retry, rejected corrupt patch, reverse merge and replay', async () => {
  const tx = await load(fixture('03_multisig_partial'))
  const a = signOnPico(scratch, tx, { resend: true })
  const b = signOnPico(scratch, tx, { keys: 'B', resend: true })
  await merge(b.slice(0, -2) + '02')
  await page.getByText(/合并失败/).waitFor()
  assert.deepEqual(await exported(), tx)
  await merge(b)
  await page.getByText(/多签合并进度/).waitFor()
  const partial = await exported()
  assert.match(partial.in[0].witness[1], /^@sig:/)
  assert.match(partial.in[0].witness[2], /^30/)
  await merge(b)
  await page.getByText(/补丁内容已存在/).waitFor()
  assert.deepEqual(await exported(), partial)
  await merge(a)
  await checkFinal(cliHex(tx))
})

test('Only a locally selected BIP84 path can sign the corresponding input', async () => {
  const tx = fixture('01_basic')
  const pub = '03f7029cbadc9b9046dff4ad75c92d52050f628507c4011324ce7742ee6910c07d'
  tx.in[0].prevScriptPubKey = tx.out[1].scriptPubKey = '0014' + hash('ripemd160', hash('sha256', pub))
  signOnPico(scratch, tx, { mode: 'unmatched' })
  await fullRoundTrip(tx, { customPath: true })
})

test('One Pico slot, BIP84 + BIP86 DEFAULT + BIP44, full signatures via BTCP1', async () => {
  const tx = await load(fixture('04_multi_in'))
  await merge(signOnPico(scratch, tx, { mode: 'switch-to-patch', pages: 4 }))
  await checkFinal(cliHex(tx))
})

for (const [name, code] of Object.entries({
  ALL: 1, NONE: 2, SINGLE: 3, ALL_ACP: 129, NONE_ACP: 130, SINGLE_ACP: 131,
})) {
  test('P2WPKH + P2TR + P2PKH, SIGHASH_' + name, async () => {
    const tx = fixture('04_multi_in')
    // SINGLE needs an output at index 2 for the third input.
    tx.out.push({ amount: 0, scriptPubKey: '6a0141' })
    for (const input of tx.in) input.sighash = code
    await fullRoundTrip(tx, { sighashWarn: code !== 1 })
  })
}

for (const order of ['AB', 'BA']) {
  test('mixed P2TR + P2WPKH + shared P2WSH, parallel ' + order, async () => {
    const tx = await load(fixture('05_mixed_partial'))
    const patches = {
      A: signOnPico(scratch, tx, { keys: 'A', pages: 2 }),
      B: signOnPico(scratch, tx, { keys: 'B', pages: 3 }),
    }
    await merge(patches[order[0]])
    await page.getByText(/多签合并进度/).waitFor()
    const halfway = await exported()
    assert.equal(halfway.in[0].witness.length, order === 'AB' ? 1 : 0)
    assert.equal(halfway.in[1].witness.length, order === 'BA' ? 2 : 0)
    assert.equal(halfway.in[2].witness.filter(w => w.startsWith('@sig:')).length, 1)
    await merge(patches[order[1]])
    await checkFinal(cliHex(tx))
  })
}

test('mixed inputs, both keys unlocked on one Pico in reverse order', async () => {
  await fullRoundTrip(fixture('05_mixed_partial'), { keys: 'BA' })
})

test('ALL|ACP + lockTime + high fee, burn and high-value anchor', async () => {
  const tx = fixture('06_warnings')
  tx.lockTime = 850000
  await fullRoundTrip(tx, { sighashWarn: true, highFee: true })
})

test('unmatched key cannot advance past the Pico summary', async () => {
  const tx = await load(fixture('01_basic'))
  signOnPico(scratch, tx, { keys: 'B', mode: 'unmatched' })
  assert.equal(await raw().inputValue(), '')
})

const hash = (algorithm, hex) => createHash(algorithm).update(Buffer.from(hex, 'hex')).digest('hex')
const p2sh = redeem => 'a914' + hash('ripemd160', hash('sha256', redeem)) + '87'
const p2wsh = script => '0020' + hash('sha256', script)
const slots = fixture('03_multisig_partial').in[0].witness
const pubkeys = {
  A: slots[1].slice(5),
  B: slots[2].slice(5),
  C: '02e1e839f771a9af60554e043de9a2c5af6dabc5bd1d32f33197097dca548e8957',
}

function multisig(signers) {
  const tx = fixture('03_multisig_partial')
  const script = (signers.length === 2 ? '52' : '53') +
    Object.values(pubkeys).map(key => '21' + key).join('') + '53ae'
  tx.in[0].prevScriptPubKey = p2wsh(script)
  tx.in[0].witness = ['', ...[...signers].map(id => '@sig:' + pubkeys[id]), script]
  return tx
}

async function parallel(tx, order, options = {}) {
  const draft = await load(tx)
  const patches = [...order].map(keys => signOnPico(scratch, draft, { ...options, keys }))
  for (const [i, patch] of patches.entries()) {
    await merge(patch)
    if (i + 1 < patches.length) {
      await page.getByText(/多签合并进度/).waitFor()
      assert.equal(await raw().inputValue(), '')
      assert.equal(await button('一键广播到 mainnet').count(), 0)
    }
  }
  await checkFinal(cliHex(tx))
}

for (const signers of ['AB', 'AC', 'BC']) {
  test('P2WSH 2-of-3 with signers ' + signers, async () => {
    await parallel(multisig(signers), signers[1] + signers[0])
  })
}

test('P2WSH 3-of-3, three independent Picos merge C → A → B', async () => {
  await parallel(multisig('ABC'), 'CAB')
})

test('legacy P2SH multisig, scriptSigItems with independent ALL and NONE|ACP slots', async () => {
  const tx = multisig('AC')
  const input = tx.in[0]
  input.prevScriptPubKey = p2sh(input.witness.at(-1))
  input.scriptSigItems = input.witness
  input.scriptSigItems[2] += ':noneacp'
  input.witness = []
  await parallel(tx, 'CA', { sighashWarn: true })
})

test('P2SH-P2WSH, first patch inserts redeemScript, second Pico signs updated draft', async () => {
  const tx = multisig('BC')
  const redeem = tx.in[0].prevScriptPubKey
  tx.in[0].prevScriptPubKey = p2sh(redeem)
  const draft = await load(tx)
  await merge(signOnPico(scratch, draft, { keys: 'B' }))
  await page.getByText(/多签合并进度/).waitFor()
  const partial = await exported()
  assert.deepEqual(partial.in[0].scriptSigItems, [redeem])
  const expected = cliHex(tx)
  const hex = signOnPico(scratch, partial, { keys: 'C', mode: 'full', pages: Math.ceil(expected.length / 200) })
  await raw().fill(hex)
  await checkFinal(expected)
})

test('P2SH-P2WPKH auto-derived redeemScript and P2WSH OP_CODESEPARATOR', async () => {
  const tx = fixture('04_multi_in')
  const [nested, , separated] = tx.in
  nested.prevScriptPubKey = p2sh(nested.prevScriptPubKey)
  nested.witness = ['@sig:' + pubkeys.A, pubkeys.A]
  const script = 'ab21' + pubkeys.A + 'ac'
  separated.prevScriptPubKey = p2wsh(script)
  separated.witness = ['@sig:' + pubkeys.A + ':allacp:cs=1', script]
  await fullRoundTrip(tx, { sighashWarn: true })
})

test('Taproot ANYONECANPAY alongside empty and explicit passthrough data', async () => {
  const tx = fixture('04_multi_in')
  tx.in[1].sighash = 129
  const extra = { outpointTxId: '77'.repeat(32), sequence: 0xffffffff, prevAmount: 240 }
  tx.in.push(
    { ...extra, outpointIndex: 0, scriptSig: '', witness: [] },
    { ...extra, outpointIndex: 1, scriptSig: '0151', witness: ['', 'abcd'] },
  )
  await fullRoundTrip(tx, { sighashWarn: true })
})

async function hotKey() {
  await button('网页热签').click()
  await page.locator('textarea[autocomplete="off"]').fill(hotA)
}

test('mixed transaction, hot A exports partial JSON → cold B completes via BTC1', async () => {
  const tx = await load(fixture('05_mixed_partial'))
  await hotKey()
  assert.ok(await button('一键热签所有可签输入').isDisabled())
  await button('导出半签名 JSON').click()
  await button('载入编辑器').click()
  await button('冷签导出').click()
  const partial = await exported()
  assert.equal(partial.in[0].witness.length, 1)
  assert.match(partial.in[2].witness[1], /^30/)
  const expected = cliHex(tx)
  const hex = signOnPico(scratch, partial, { keys: 'B', mode: 'full', pages: Math.ceil(expected.length / 200) })
  await raw().fill(hex)
  await checkFinal(expected)
})

test('mixed transaction, cold B patch → hot A finishes remaining inputs', async () => {
  const tx = await load(fixture('05_mixed_partial'))
  await merge(signOnPico(scratch, tx, { keys: 'B', pages: 3 }))
  await page.getByText(/多签合并进度/).waitFor()
  await hotKey()
  await button('一键热签所有可签输入').click()
  await checkFinal(cliHex(tx))
})

test('valid signature for a different sighash policy is refused, draft stays intact', async () => {
  const tx = await load(multisig('AB'))
  const other = structuredClone(tx)
  other.in[0].witness[1] += ':none'
  const patch = signOnPico(scratch, other, { sighashWarn: true })
  await merge(patch)
  await page.getByText(/sighash differs from draft/).waitFor()
  assert.deepEqual(await exported(), tx)
  assert.equal(await button('一键广播到 mainnet').count(), 0)
})

test('seven input types, three Picos, ten signatures, bad final entry rolls back whole patch', async () => {
  // Standard inputs belong to A. Three separate multisigs require AB, BC and AC.
  // B also supplies a nested key-path signature.
  const tx = fixture('04_multi_in')
  const native = multisig('AB').in[0]
  const legacy = multisig('BC').in[0]
  legacy.outpointIndex = 2
  legacy.prevScriptPubKey = p2sh(legacy.witness.at(-1))
  legacy.scriptSigItems = legacy.witness
  legacy.witness = []
  const nested = multisig('AC').in[0]
  nested.outpointIndex = 3
  nested.prevScriptPubKey = p2sh(nested.prevScriptPubKey)
  nested.witness[1] += ':allacp'
  const key = fixture('05_mixed_partial').in[1]
  key.prevScriptPubKey = p2sh(key.prevScriptPubKey)
  key.witness = ['@sig:' + pubkeys.B, pubkeys.B]
  tx.in.push(native, legacy, nested, key)
  tx.out[0].amount += 65_000_000
  tx.lockTime = 850000

  const draft = await load(tx)
  const a = signOnPico(scratch, draft, { keys: 'A', pages: 5, sighashWarn: true })
  const b = signOnPico(scratch, draft, { keys: 'B', pages: 3, sighashWarn: true })
  const c = signOnPico(scratch, draft, { keys: 'C', pages: 2, sighashWarn: true })
  await merge(a.slice(0, -2) + '01')
  await page.getByText(/sighash differs from draft/).waitFor()
  assert.deepEqual(await exported(), draft)
  await merge(a)
  await merge(c)
  const partial = await exported()
  assert.match(partial.in[4].scriptSigItems[2], /^30/)
  assert.match(partial.in[4].scriptSigItems[1], /^@sig:/)
  await merge(b)
  await checkFinal(cliHex(tx))
})

test('unfinished draft survives reload, networks stay separate, WIF stays in memory', async () => {
  const tx = await load(fixture('04_multi_in'))
  await hotKey()
  const amount = page.locator('.field').filter({ hasText: '金额 (sat)' }).locator('input').first()
  await amount.fill('42+')
  assert.equal(await page.evaluate(w => JSON.stringify([sessionStorage, localStorage]).includes(w), wifs[0]), false)
  await page.reload()
  assert.equal(await amount.inputValue(), '42+')
  await button('网页热签').click()
  assert.equal(await page.locator('textarea[autocomplete="off"]').inputValue(), '')
  await button('Testnet4').click()
  if (await amount.count()) assert.notEqual(await amount.inputValue(), '42+')
  await button('Mainnet').click()
  assert.equal(await amount.inputValue(), '42+')
  await button('冷签导出').click()
  await amount.fill(String(tx.out[0].amount))
  assert.deepEqual(await exported(), tx)
})

test('draft persists across tabs automatically and New clears the current network', async () => {
  const tx = await load(fixture('04_multi_in'))
  const key = 'btcsigner_draft_v1_mainnet'
  assert.ok(await page.evaluate(k => localStorage.getItem(k) && !sessionStorage.getItem(k), key))
  const other = await page.context().newPage()
  try {
    await other.goto(origin)
    await other.getByRole('button', { name: '预览格式化 JSON' }).click()
    assert.deepEqual(JSON.parse(await other.locator('.col-right pre.code-box').innerText()), tx)
  } finally { await other.close() }
  page.once('dialog', d => d.accept())
  await button('新建').click()
  assert.equal(await page.evaluate(k => localStorage.getItem(k), key), null)
  await page.reload()
  await page.getByText('暂无输出').first().waitFor()
})

test('an open tab upgrades its old session draft on reload', async () => {
  const tx = await load(fixture('04_multi_in'))
  const key = 'btcsigner_draft_v1_mainnet'
  await page.evaluate(k => {
    sessionStorage.setItem(k, localStorage.getItem(k))
    localStorage.removeItem(k)
  }, key)
  await page.reload()
  assert.deepEqual(await exported(), tx)
  assert.ok(await page.evaluate(k => localStorage.getItem(k) && !sessionStorage.getItem(k), key))
})

test('reload verifies partial signatures, continues multisig and rejects corrupted cache', async () => {
  const tx = await load(fixture('03_multisig_partial'))
  const a = signOnPico(scratch, tx)
  const b = signOnPico(scratch, tx, { keys: 'B' })
  await merge(a)
  const partial = await exported()
  await page.reload()
  assert.deepEqual(await exported(), partial)
  await merge(b)
  await checkFinal(cliHex(tx))
  await page.evaluate(() => {
    const key = 'btcsigner_draft_v1_mainnet'
    const d = JSON.parse(localStorage[key])
    d.inputs[0].witness[1] = '00'
    localStorage[key] = JSON.stringify(d)
  })
  await page.reload()
  assert.deepEqual(await exported(), tx)
})

test('OP_RETURN switches to raw, preserves real data, warns and wraps unknown script in place', async () => {
  const tx = await load(fixture('04_multi_in'))
  await button('+ OP_RETURN').click()
  const last = page.locator('.col-left .item-card').last()
  await last.getByText('原始脚本', { exact: true }).click()
  const change = last.getByRole('button', { name: '设为找零' })
  assert.ok(await change.isEnabled())
  const hex = last.locator('input').first()
  assert.equal(await hex.inputValue(), '')
  await last.getByText('OP_RETURN', { exact: true }).first().click()
  await last.locator('input').first().fill('hi')
  await last.getByText('原始脚本', { exact: true }).click()
  assert.equal(await hex.inputValue(), '6a026869')
  assert.ok(await change.isDisabled())
  await hex.fill('51024e73')
  assert.ok(await change.isDisabled())
  await hex.fill('51')
  assert.ok(await change.isEnabled())
  await button('用 P2SH / P2WSH 封装').click()
  await button('填入输出').last().click()
  const result = await exported()
  assert.equal(result.out.length, tx.out.length + 1)
  assert.match(result.out.at(-1).scriptPubKey, /^0020/)
})

async function dragFirstDown(list) {
  const rows = page.locator('.tx-' + list + ' .mini-row')
  await rows.nth(1).scrollIntoViewIfNeeded()
  const grip = await rows.first().locator('.tx-grip').boundingBox()
  const dest = await rows.nth(1).boundingBox()
  await page.mouse.move(grip.x + 12, grip.y + 12)
  await page.mouse.down()
  await page.mouse.move(dest.x + 32, dest.y + dest.height - 5, { steps: 12 })
  await page.mouse.up()
}

test('overview drag changes editor order, keeps change attached and rolls back a signed draft', async () => {
  const tx = await load(fixture('04_multi_in'))
  await merge(signOnPico(scratch, tx, { mode: 'switch-to-patch', pages: 4 }))
  await checkFinal(cliHex(tx))
  page.once('dialog', d => d.dismiss())
  await dragFirstDown('inputs')
  await checkFinal(cliHex(tx))
  page.once('dialog', d => d.accept())
  await dragFirstDown('inputs')
  assert.equal(await raw().inputValue(), '')
  tx.in.splice(1, 0, tx.in.shift())
  assert.deepEqual(await exported(), tx)
  await button('设为找零').first().click()
  const before = await exported()
  await dragFirstDown('outputs')
  assert.deepEqual((await exported()).out, before.out.reverse())
  await page.reload()
  await page.locator('.tx-outputs .mini-row').nth(1).getByText('找零').waitFor()
})

test('phone-sized touch drag and keyboard reorder warn about SINGLE pairing', async () => {
  const data = fixture('04_multi_in')
  data.in[0].sighash = 3
  const tx = await load(data)
  const cdp = await page.context().newCDPSession(page)
  const oldSize = page.viewportSize()
  try {
    await page.setViewportSize({ width: 390, height: 844 })
    await cdp.send('Emulation.setTouchEmulationEnabled', { enabled: true })
    const list = page.locator('.tx-outputs')
    await list.evaluate(el => el.scrollIntoView({ block: 'center' }))
    const grip = list.locator('.tx-grip').first()
    const a = await grip.boundingBox()
    const b = await list.locator('.mini-row').last().boundingBox()
    const send = (type, y) => cdp.send('Input.dispatchTouchEvent', {
      type, touchPoints: y ? [{ x: a.x + 15, y }] : [],
    })
    let warning = ''
    page.once('dialog', d => { warning = d.message(); return d.accept() })
    await send('touchStart', a.y + 14)
    for (let y = a.y + 20; y < b.y + b.height - 5; y += 10) await send('touchMove', y)
    // Sortable's touch fallback polls the element underneath the finger.
    await page.waitForTimeout(180)
    await send('touchEnd')
    assert.match(warning, /SIGHASH_SINGLE/)
    assert.deepEqual((await exported()).out, [...tx.out].reverse())
    page.once('dialog', d => d.accept())
    await grip.press('ArrowDown')
    assert.deepEqual((await exported()).out, tx.out)
  } finally {
    await cdp.send('Emulation.setTouchEmulationEnabled', { enabled: false })
    await cdp.detach()
    await page.setViewportSize(oldSize)
  }
})

async function setApiUrl(url) {
  const input = page.locator('.api-box input')
  await input.fill(url)
  await input.dispatchEvent('change')
}

async function clearDraft() {
  const onDialog = d => d.accept()
  page.on('dialog', onDialog)
  try {
    await button('新建').click()
  } finally {
    page.off('dialog', onDialog)
  }
}

test('API network verification detects genesis mismatch and offline mode disables online controls', async () => {
  await page.goto(origin)
  await button('Mainnet').click()
  await setApiUrl(mockOrigin)
  mockEsplora.genesis = GENESIS_MAINNET
  await button('检测').click()
  await page.locator('.desktop-api-badge', { hasText: 'API ✓' }).waitFor()

  mockEsplora.genesis = GENESIS_TESTNET4
  await button('检测').click()
  await page.locator('.desktop-api-badge', { hasText: 'API 跨网' }).waitFor()

  // Toggle offline mode on -> online actions disabled, zero requests made.
  const reqsBefore = mockEsplora.requestCount
  await button('离线模式').click()
  assert.ok(await button('检测').isDisabled())
  assert.ok(await button('按地址查 UTXO').isDisabled())
  assert.ok(await button('批量追加 txid:vout').isDisabled())
  assert.equal(mockEsplora.requestCount, reqsBefore)

  // Restore online mode and default API URL.
  await button('离线模式 ✓').click()
  assert.ok(await button('检测').isEnabled())
  await button('默认').click()
})

test('Esplora single fetch, txid mismatch guard, batch dedup and address UTXO lookup', async () => {
  const baseTx = fixture('01_basic')
  const signedHex = cliHex(baseTx)
  // Cross-check the locally decoded txid against the independent fixture.
  await page.goto(origin)
  await button('Mainnet').click()
  await setApiUrl(mockOrigin)
  await clearDraft()
  await raw().fill(signedHex)
  const txid = (await page.locator('.col-right .kv-val-hash').innerText()).trim()
  assert.equal(txid, basicTxid)
  await raw().fill('')

  mockEsplora.txHex.set(txid, signedHex)
  const wrongTxid = 'ab'.repeat(32)
  mockEsplora.txHex.set(wrongTxid, signedHex)

  // 1. Single input fetch populates prevAmount & prevScriptPubKey.
  await button('+ 手动输入').click()
  const card = page.locator('#sec-inputs .item-card').first()
  await card.locator('.field').filter({ hasText: 'Outpoint TXID' }).locator('input').fill(txid)
  await card.locator('.field').filter({ hasText: 'Vout' }).locator('input').fill('0')
  await card.getByRole('button', { name: '拉取链上数据' }).click()
  await assert.doesNotReject(() =>
    page.waitForFunction(
      expected => document.querySelector('#sec-inputs .item-card .grid-2 input')?.value === expected,
      String(baseTx.out[0].amount),
    ),
  )

  // 2. API returning a transaction with mismatched txid is rejected safely.
  await card.locator('.field').filter({ hasText: 'Outpoint TXID' }).locator('input').fill(wrongTxid)
  await card.getByRole('button', { name: '拉取链上数据' }).click()
  await card.locator('.alert-danger').filter({ hasText: 'txid 不匹配' }).waitFor()

  const prevField = label => card.locator('.field').filter({ hasText: label }).locator('input')
  assert.equal(await prevField('PrevAmount').inputValue(), '')
  assert.equal(await prevField('PrevScriptPubKey').inputValue(), '')

  // Restore valid txid on input #0 for dedup test.
  await card.locator('.field').filter({ hasText: 'Outpoint TXID' }).locator('input').fill(txid)

  // 3. Batch append skips duplicate (vout 0) and appends new vout 1.
  await button('批量追加 txid:vout').click()
  const batch = page.locator('.modal-card textarea')
  await batch.fill(`${txid}:1\n${wrongTxid}:2`)
  await button('拉取并追加').click()
  await page.locator('.modal-card .alert-danger').filter({ hasText: 'txid 不匹配' }).waitFor()
  assert.equal(await page.locator('#sec-inputs .item-card').count(), 1)
  await page.locator('.modal-card textarea').fill(`# comment\n${txid}:0\n${txid}:1\n`)
  await button('拉取并追加').click()
  await page.locator('.modal-card').waitFor({ state: 'hidden' })
  assert.equal(await page.locator('#sec-inputs .item-card').count(), 2)

  // The address has a genuine 1 BTC output. Neither a P2A nor a false amount may sneak in.
  const targetAddr = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'
  const valid = { txid: parentTxid, vout: 0, value: 100000000, status: { confirmed: true, block_height: 800000 } }
  mockEsplora.txHex.set(parentTxid, parentHex)
  await button('按地址查 UTXO').click()
  await page.locator('.modal-card input.input').fill(targetAddr)
  for (const invalid of [
    { ...valid, txid, vout: 2, value: 240 },
    { ...valid, value: 99999999 },
  ]) {
    const rows = invalid.txid === txid ? [valid, invalid] : [invalid]
    mockEsplora.addressUtxos.set(targetAddr, rows)
    await button('查询').click()
    await page.locator('.modal-card').getByText(`共 ${rows.length} 个 UTXO`).waitFor()
    await button('追加已选 UTXO').click()
    await page.locator('.modal-card .alert-danger').filter({ hasText: '脚本或金额' }).waitFor()
    assert.equal(await page.locator('#sec-inputs .item-card').count(), 2)
  }
  mockEsplora.addressUtxos.set(targetAddr, [valid])
  await button('查询').click()
  await button('追加已选 UTXO').click()
  await page.locator('.modal-card').waitFor({ state: 'hidden' })
  const added = page.locator('#sec-inputs .item-card').nth(2)
  const value = label => added.locator('.field').filter({ hasText: label }).locator('input').inputValue()
  assert.equal(await value('Outpoint TXID'), parentTxid)
  assert.equal(await value('Vout'), '0')
  assert.equal(await value('PrevAmount'), '100000000')
  assert.equal(await value('PrevScriptPubKey'), '0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2')
  await added.locator('.field').filter({ hasText: 'Vout' }).locator('input').fill('1')
  assert.equal(await value('PrevAmount'), '')
  assert.equal(await value('PrevScriptPubKey'), '')
  await button('默认').click()
})

// Independently serialize a small BIP174 fixture from the public mixed-input demo.
// All compact sizes here are one byte. The P2PKH input requires a full parent.
function mixedPsbt() {
  const tx = fixture('04_multi_in')
  const le = (n, size) => Buffer.from(n.toString(16).padStart(size * 2, '0'), 'hex').reverse().toString('hex')
  function sized(hex) {
    assert.ok(hex.length / 2 < 253)
    return le(hex.length / 2, 1) + hex
  }
  const output = (amount, script) => le(amount, 8) + sized(script)
  const prev = tx.in.map(i => output(i.prevAmount, i.prevScriptPubKey))
  const parent = '0200000001' + '11'.repeat(32) + '0000000000ffffffff03' + prev.join('') + '00000000'
  const digest = hash('sha256', hash('sha256', parent))
  for (const i of tx.in) i.outpointTxId = Buffer.from(digest, 'hex').reverse().toString('hex')
  tx.in[0].sighash = 0x81
  tx.in[1].sighash = 1 // Explicit Taproot ALL must not become DEFAULT.
  tx.in[1].sequence = 0xffffffff
  tx.out.push({ amount: 0, scriptPubKey: '6a4c0141' })
  const unsigned = '0200000003' + tx.in.map(i =>
    digest + le(i.outpointIndex, 4) + '00' + le(i.sequence, 4)).join('') +
    '03' + tx.out.map(o => output(o.amount, o.scriptPubKey)).join('') + '00000000'
  const bytes = Buffer.from('70736274ff0100' + sized(unsigned) + '00' +
    '0100' + sized(parent) + '0101' + sized(prev[0]) + '0103048100000000' +
    '0101' + sized(prev[1]) + '0103040100000000' +
    '0100' + sized(parent) + '00' + '000000', 'hex')
  return { tx, bytes }
}

test('PSBT v0 Base64 → mixed inputs → Pico IR and QR → verified signed transaction', async () => {
  const { tx, bytes } = mixedPsbt()
  await load(fixture('01_basic'))
  await button('导入').click()
  await button('PSBT').click()
  const text = bytes.toString('base64')
  await page.locator('.modal-card textarea').fill(text.slice(0, 50) + '\n' + text.slice(50))
  await button('载入编辑器').click()
  const imported = await exported()
  assert.deepEqual(imported, tx)
  assert.ok(!await page.evaluate(s => JSON.stringify(localStorage).includes(s), text))
  const expected = cliHex(tx)
  const hex = signOnPico(scratch, imported, { mode: 'full', pages: Math.ceil(expected.length / 200), sighashWarn: true })
  await raw().fill(hex)
  await checkFinal(expected)
})

test('invalid PSBT leaves draft intact and binary .psbt replaces it on Testnet4', async () => {
  const { tx, bytes } = mixedPsbt()
  const original = await load(fixture('01_basic'), 'Testnet4')
  await button('导入').click()
  await button('PSBT').click()
  const modal = page.locator('.modal-card')
  // Add final scriptSig to the last input before its terminator and three empty output maps.
  const finalized = Buffer.concat([bytes.subarray(0, -4), Buffer.from('01070151', 'hex'), bytes.subarray(-4)])
  for (const [bad, reason] of [
    ['%!', 'Base64'],
    [bytes.subarray(0, -1).toString('base64'), 'PSBT v0'],
    [Buffer.concat([bytes, Buffer.of(0)]).toString('base64'), '多余数据'],
    [finalized.toString('base64'), '最终解锁'],
  ]) {
    await modal.locator('textarea').fill(bad)
    await button('载入编辑器').click()
    await modal.locator('.alert-danger').filter({ hasText: reason }).waitFor()
    assert.deepEqual(await exported(), original)
  }
  await modal.locator('input[type=file]').setInputFiles({
    name: 'mixed.psbt', mimeType: 'application/octet-stream', buffer: bytes,
  })
  await button('载入编辑器').click()
  await modal.waitFor({ state: 'hidden' })
  assert.deepEqual(await exported(), tx)
  await page.reload()
  await button('Testnet4').click()
  assert.deepEqual(await exported(), tx)
})

test('an extensionless Base64 PSBT file can be imported offline', async () => {
  const { tx, bytes } = mixedPsbt()
  await page.goto(origin)
  await button('Mainnet').click()
  const before = mockEsplora.requestCount
  await button('离线模式').click()
  await button('导入').click()
  await button('PSBT').click()
  const modal = page.locator('.modal-card')
  await modal.locator('input[type=file]').setInputFiles({
    name: 'tx', mimeType: 'text/plain', buffer: Buffer.from(bytes.toString('base64') + '\n'),
  })
  await button('载入编辑器').click()
  await modal.waitFor({ state: 'hidden' })
  assert.deepEqual(await exported(), tx)
  assert.equal(mockEsplora.requestCount, before)
  await button('离线模式 ✓').click()
})

test('ImportModal supports raw hex and TXID fetch with or without prevouts for RBF', async () => {
  const baseTx = fixture('01_basic')
  baseTx.in[0].outpointTxId = parentTxid
  const signedHex = cliHex(baseTx)
  await page.goto(origin)
  await button('Mainnet').click()
  await setApiUrl(mockOrigin)
  await clearDraft()

  // 1. Import raw hex -> 解码核对
  await button('导入').click()
  await page.locator('.modal-card .tabs button', { hasText: '原始 Hex' }).click()
  await page.locator('.modal-card textarea').fill(signedHex)
  await page.locator('.modal-card .modal-footer').getByRole('button', { name: '解码核对' }).click()
  await page.locator('.modal-card').waitFor({ state: 'hidden' })
  await page.locator('.col-right .kv-val-hash').waitFor()
  const txid = (await page.locator('.col-right .kv-val-hash').innerText()).trim()

  mockEsplora.txHex.set(txid, signedHex)
  assert.equal(txid, 'ae3b62869141dfc4128205845c689b5788fd155ca95e2972bd9c70c400f97de8')
  mockEsplora.txHex.set(parentTxid, signedHex) // deliberately wrong parent
  const wrong = 'cd'.repeat(32)
  mockEsplora.txHex.set(wrong, signedHex)

  // 2. Import from TXID with fetchPrevouts=true -> strips witness & populates prevout for RBF.
  await button('导入').click()
  await page.locator('.modal-card .tabs button', { hasText: '从 TXID 拉取' }).click()
  const importButtons = page.locator('.modal-card .modal-footer')
  await page.locator('.modal-card input.input').fill(wrong)
  for (const name of ['解码核对', '载入编辑器']) {
    await importButtons.getByRole('button', { name }).click()
    await page.locator('.modal-card .alert-danger').filter({ hasText: 'txid 不匹配' }).waitFor()
  }
  await page.locator('.modal-card input.input').fill(txid)
  await importButtons.getByRole('button', { name: '载入编辑器' }).click()
  await page.locator('.modal-card .alert-danger').filter({ hasText: 'txid 不匹配' }).waitFor()
  assert.equal(await page.locator('#sec-inputs .item-card').count(), 0)
  mockEsplora.txHex.set(parentTxid, parentHex)
  await page.locator('.modal-card input.input').fill(txid)
  await page.locator('.modal-card .modal-footer').getByRole('button', { name: '载入编辑器' }).click()
  await page.locator('.modal-card').waitFor({ state: 'hidden' })
  const rbfDraft = await exported()
  assert.equal(rbfDraft.in[0].prevAmount, baseTx.in[0].prevAmount)
  assert.equal(rbfDraft.in[0].prevScriptPubKey, baseTx.in[0].prevScriptPubKey)
  assert.deepEqual(rbfDraft.in[0].witness, [])

  // 3. Import from TXID with fetchPrevouts=false -> preserves signed witness.
  await button('导入').click()
  await page.locator('.modal-card .tabs button', { hasText: '从 TXID 拉取' }).click()
  await page.locator('.modal-card input.input').fill(txid)
  await page.locator('.modal-card input[type="checkbox"]').uncheck()
  await page.locator('.modal-card .modal-footer').getByRole('button', { name: '载入编辑器' }).click()
  await page.locator('.modal-card').waitFor({ state: 'hidden' })
  const rawDraft = await exported()
  assert.equal(rawDraft.in[0].witness.length, 2)
  await button('默认').click()
})

test('Broadcast honors mainnet confirmation, handles HTTP errors and allows empty-draft broadcast', async () => {
  const tx = fixture('01_basic')
  const signedHex = cliHex(tx)
  await load(tx, 'Mainnet')
  await setApiUrl(mockOrigin)
  await raw().fill(signedHex)
  await page.getByText(/与草稿一致/).waitFor()

  mockEsplora.broadcasts.length = 0
  mockEsplora.broadcastError = ''

  // Dismissing mainnet confirm must NOT POST.
  page.once('dialog', d => d.dismiss())
  await button('一键广播到 mainnet').click()
  assert.equal(mockEsplora.broadcasts.length, 0)

  // Even a 200 with a plausible but unrelated txid cannot count as success.
  mockEsplora.broadcastReply = 'ab'.repeat(32)
  page.once('dialog', d => d.accept())
  await button('一键广播到 mainnet').click()
  await page.locator('.col-right .alert-danger').filter({ hasText: 'TXID 不匹配' }).waitFor()
  assert.equal(await page.locator('.col-right .alert-success').filter({ hasText: '广播成功' }).count(), 0)
  assert.deepEqual(mockEsplora.broadcasts, [signedHex])
  mockEsplora.broadcasts.length = 0
  mockEsplora.broadcastReply = basicTxid

  // Accepting mainnet confirm POSTs the exact signed hex.
  page.once('dialog', d => d.accept())
  await button('一键广播到 mainnet').click()
  await page.locator('.col-right .alert-success').filter({ hasText: '广播成功' }).waitFor()
  assert.deepEqual(mockEsplora.broadcasts, [signedHex])

  // Broadcast error surfaces clearly.
  mockEsplora.broadcastError = 'min relay fee not met'
  page.once('dialog', d => d.accept())
  await button('一键广播到 mainnet').click()
  await page.locator('.col-right .alert-danger').filter({ hasText: 'min relay fee not met' }).waitFor()

  // Standalone empty-draft decode & direct broadcast on Testnet4 (no confirm dialog).
  mockEsplora.broadcastError = ''
  mockEsplora.broadcasts.length = 0
  await button('Testnet4').click()
  await setApiUrl(mockOrigin)
  await clearDraft()
  await raw().fill(signedHex)
  await page.getByText(/没有可用草稿/).waitFor()
  await button('一键广播到 testnet4').click()
  await page.locator('.col-right .alert-success').filter({ hasText: '广播成功' }).waitFor()
  assert.deepEqual(mockEsplora.broadcasts, [signedHex])
  await button('默认').click()
  await button('Mainnet').click()
  await button('默认').click()
})

test('ScriptAddressModal list/text sync, cold QR SVG and arithmetic amount / auto-change', async () => {
  await page.goto(origin)
  await button('Mainnet').click()
  await clearDraft()

  // 1. Script builder text -> list bidirectional sync -> insert P2WSH output.
  await button('脚本构造').click()
  await page.locator('.modal-card .tabs button', { hasText: '脚本源码' }).click()
  await page.locator('.modal-card textarea').fill('144\nOP_CHECKSEQUENCEVERIFY\nOP_DROP\nOP_TRUE')
  await page.locator('.modal-card .tabs button', { hasText: '指令列表' }).click()
  assert.equal(await page.locator('.modal-card .script-step-row').count(), 4)
  await page.locator('.modal-card').getByRole('button', { name: '填入输出' }).last().click()
  assert.equal(await page.locator('#sec-outputs .item-card').count(), 1)

  // 2. Arithmetic amount expression evaluates & commits on blur, and cold QR renders SVG.
  const tx = fixture('01_basic')
  await load(tx, 'Mainnet')
  const amtInput = page.locator('#sec-outputs .item-card').first()
    .locator('.field').filter({ hasText: '金额 (sat)' }).locator('input')
  await amtInput.fill('50000 - 1000')
  await amtInput.blur()
  assert.equal(await amtInput.inputValue(), '49000')

  await button('二维码').click()
  await page.locator('.qr-box svg').waitFor()
})
