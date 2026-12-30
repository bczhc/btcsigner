// Only public demo wallets are used. A fresh simulator starts for each signing session.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

const demos = resolve('../crates/pico-sim/demos')
export const fixture = name => JSON.parse(readFileSync(join(demos, name + '.json'), 'utf8'))
export const wifs = [...readFileSync(join(demos, 'README.md'), 'utf8').matchAll(/WIF: `([^`]+)`/g)].map(m => m[1])
// A third public BIP39 test vector, using the default BIP84 path.
wifs.push('L5H8k3AWz1uWMJAucxquWRZFfkkG69q4AHEf9AWpwzW1PYhLzmBP')
// Public demo A at m/84'/0'/12'/1/345, also tested through simulated controls.
wifs.push('L4RtTt27xiSZw8p7azQLHPbGDyHYAyA9Nn7GBLCLVa1jsxa8RRtH')
const wallets = {
  A: fixture('demo-config').keys[0],
  B: fixture('cosigner-b-config').keys[0],
  C: { mnemonic: 'legal winner thank year wave sausage worth useful legal winner thank yellow', unlock: true },
}
const binaries = {}

export function buildTools() {
  const log = execFileSync('cargo', ['build', '--locked', '--message-format=json-render-diagnostics',
    '-p', 'pico-sim', '-p', 'btcsigner', '--bin', 'pico-sim', '--bin', 'btcsigner'], { encoding: 'utf8' })
  for (const line of log.trim().split('\n')) {
    const item = JSON.parse(line)
    if (item.executable) binaries[item.target.name] = item.executable
  }
}

// Same signing core, different front end. Compare the whole wire transaction,
// including witness data (which a txid comparison would miss).
export function cliHex(tx, network = 'mainnet') {
  const keys = network === 'testnet4' ? ['cTGhosGriPpuGA586jemcuH9pE9spwUmneMBmYYzrQEbY92DJrbo'] : wifs
  const log = execFileSync(binaries.btcsigner, ['-', '--yes', '--network', network, ...keys.flatMap(w => ['--key', w])],
    { input: JSON.stringify(tx), encoding: 'utf8' })
  return log.match(/--- signed transaction \(hex\) ---\n([a-f0-9]+)/)[1]
}

function readQr(dir, magic, pages) {
  const fragments = []
  let checksum
  for (let i = 1; i <= pages; i++) {
    const png = join(dir, i + '.png')
    const qr = execFileSync('zbarimg', ['--quiet', '--nodbus', '--raw', png], { encoding: 'utf8' }).trim()
    const match = qr.match(/^(BTCP?1)(\d+)\/(\d+)\/([0-9A-F]{16})\/([0-9A-F]+)$/)
    assert.ok(match, 'invalid OLED QR frame')
    const [, prefix, index, total, sha, hex] = match
    assert.equal(prefix, magic)
    assert.equal(Number(index), i)
    assert.equal(Number(total), pages)
    assert.equal(hex.length % 2, 0)
    if (i < pages) assert.equal(hex.length, 200)
    checksum ??= sha
    assert.equal(sha, checksum)
    fragments.push(hex)
  }
  const hex = fragments.join('')
  const digest = createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex')
  assert.equal(digest.slice(0, 16).toUpperCase(), checksum)
  return magic === 'BTCP1' ? 'BTCP1:' + hex : hex.toLowerCase()
}

export function signOnPico(scratch, tx, {
  keys = 'A', network = 'mainnet', mode = 'partial', pages = 1, sighashWarn = false,
  highFee = false, resend = false, customPath = false,
} = {}) {
  const dir = mkdtempSync(join(scratch, 'pico-'))
  const config = { network, ephemeral: true, keys: [...keys].map(k => wallets[k]) }
  writeFileSync(join(dir, 'config.json'), JSON.stringify(config))
  writeFileSync(join(dir, 'draft.json'), JSON.stringify(tx))
  const script = []
  const expected = []
  function step(command, ui) {
    script.push(command, 'state')
    expected.push(ui)
  }
  if (customPath) {
    // Change A's coordinates on the simulated device. IR never carries them.
    step('press next\npress ok\npress next 3\npress ok', 'PathMenu')
    step('press ok\nmorse 12\npress ok', 'PathMenu')
    step('press next\npress ok\npress next\npress ok', 'PathMenu')
    step('press next\npress ok\nmorse 345\npress ok', 'PathMenu')
    step('press next\npress ok', 'PathConfirm')
    step('press ok', 'KeyDetail')
    step('press ok 2\npress back 2', 'Idle')
  }
  if (resend) {
    step('ir-send draft.json drop=1 corrupt=3\npress ok', 'Receiving')
    step('ir-resend draft.json 1,3\npress ok', 'Review')
  } else {
    step('ir-send draft.json\npress ok', 'Review')
  }
  step('press next', 'Summary')
  if (mode === 'unmatched') {
    step('press next', 'Summary')
    step('press ok', 'Keys')
  } else {
    function warning(ui) {
      step('press next', ui)
      step('press ok', ui) // OK must never sign on a warning screen.
    }
    if (sighashWarn) warning('SighashWarn')
    if (tx.lockTime) warning('LockTimeWarn')
    tx.out.forEach((_, i) => step('press next', 'ReviewOut { idx: ' + i + ' }'))
    if (highFee) warning('HighFeeWarn')
    step('press next', 'Confirm')
    step('press ok', 'Signed')
    if (mode === 'switch-to-patch') step('press ok', 'Signed')
    step('press next', 'Qr')
    for (let i = 1; i <= pages; i++) {
      if (i > 1) step('press next', 'Qr')
      script.push('shot ' + i + '.png')
    }
  }
  step('wait 310000', 'Idle')
  const log = execFileSync(binaries['pico-sim'], ['--config', 'config.json', '--script', '-'],
    { cwd: dir, input: script.join('\n'), encoding: 'utf8' })
  const states = log.split('\n').filter(line => line.startsWith('{')).map(line => JSON.parse(line))
  assert.deepEqual(states.map(s => s.ui), expected)
  assert.ok(states.every(s => s.network === network))
  assert.equal(states.at(-1).unlocked, 0)
  if (mode === 'unmatched') {
    assert.ok(states.every(s => s.patch === null))
    assert.doesNotMatch(log, /signed_hex=/)
    return
  }
  // Never use signed bytes from the log as input to the browser.
  return readQr(dir, mode === 'full' ? 'BTC1' : 'BTCP1', pages)
}
