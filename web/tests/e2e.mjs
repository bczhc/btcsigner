// Runs the production bundle with only loopback traffic. Uses public demo keys.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, before, after } from 'node:test'
import { chromium } from 'playwright'
import { preview } from 'vite'

import { buildTools, cliHex, fixture, signOnPico, wifs } from './pico.mjs'

const scratch = mkdtempSync(join(tmpdir(), 'btcsigner-test-'))
const errors = []
let server, browser, page, origin
before(async () => {
  buildTools()
  server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
  origin = 'http://127.0.0.1:' + server.httpServer.address().port
  const executablePath = process.env.CHROMIUM_PATH || (existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined)
  browser = await chromium.launch({ headless: true, executablePath })
  page = await (await browser.newContext()).newPage()
  page.setDefaultTimeout(7000)
  page.on('pageerror', e => errors.push(e.message))
  await page.context().route('**/*', route => {
    const url = new URL(route.request().url())
    if (url.origin === origin) return route.continue()
    errors.push('unexpected external request: ' + url.origin)
    return route.abort()
  })
})
after(async () => {
  await browser?.close()
  await server?.close()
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
  const wif = wifs[0]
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
  const expected = cliHex(original)
  const network = options.network ?? 'mainnet'
  const tx = await load(original, network === 'testnet4' ? 'Testnet4' : 'Mainnet')
  const hex = signOnPico(scratch, tx, {
    ...options, mode: 'full', pages: Math.ceil(expected.length / 200),
  })
  await raw().fill(hex)
  await checkFinal(expected, network)
}

test('Testnet4 P2WPKH → four outputs including P2A and OP_RETURN → multi-page BTC1', async () => {
  await fullRoundTrip(fixture('01_basic'), { network: 'testnet4', resend: true })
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
  await hotKey(0)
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

test('P2WPKH + P2TR DEFAULT + legacy P2PKH, full signatures via BTCP1', async () => {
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
  C: '03857ccdf8a26aa0ea206ec6b37c31b29e99a9f03cf8de2367a74fd085578b4146',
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

async function hotKey(index) {
  await button('网页热签').click()
  await page.locator('textarea[autocomplete="off"]').fill(wifs[index])
}

test('mixed transaction, hot A exports partial JSON → cold B completes via BTC1', async () => {
  const tx = await load(fixture('05_mixed_partial'))
  await hotKey(0)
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
  await hotKey(0)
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
  await hotKey(0)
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
