import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  describeSequence,
  evalSatExpression,
  formatBtc,
  formatSats,
  formatSigPlaceholderUi,
  isArithmeticExpr,
  parseOutpointLines,
  parseSigPlaceholderUi,
  parseU32,
  parseUInt,
} from '../src/utils/format.ts'

test('evalSatExpression handles precedence, parens, unary ops and rejects invalid input', () => {
  assert.equal(evalSatExpression('1290084-1000'), 1289084)
  assert.equal(evalSatExpression('100000 - 141*2'), 99718)
  assert.equal(evalSatExpression('(100000 - 141) * 2'), 199718)
  assert.equal(evalSatExpression('100_000 - 1,000'), 99000)
  assert.equal(evalSatExpression('100 000'), 100000)
  assert.equal(evalSatExpression('50000 / 2'), 25000)
  assert.equal(evalSatExpression('5 / 2'), 3)
  assert.equal(evalSatExpression('+42'), 42)
  assert.equal(evalSatExpression('-(-10)'), 10)
  assert.equal(evalSatExpression('0'), 0)

  for (const bad of [
    '',
    '   ',
    '10 / 0',
    '10 - 20',
    '(10 + 20',
    '10 + 20)',
    '10 +',
    '* 5',
    '1.2.3',
    '1e30',
    'alert(1)',
    '10 (20)',
  ]) {
    assert.equal(evalSatExpression(bad), null, `expected null for ${JSON.stringify(bad)}`)
  }

  assert.equal(isArithmeticExpr('1000'), false)
  assert.equal(isArithmeticExpr('1000-100'), true)
  assert.equal(isArithmeticExpr(''), false)
})

test('parseOutpointLines parses comments/whitespace and rejects malformed entries', () => {
  const txidA = 'A'.repeat(64)
  const txidB = '0123456789abcdef'.repeat(4)
  const parsed = parseOutpointLines(`
    # comment
    ${txidA}:0

    ${txidB} : 42
  `)
  assert.deepEqual(parsed, [
    { txid: 'a'.repeat(64), vout: 0 },
    { txid: txidB, vout: 42 },
  ])

  assert.deepEqual(parseOutpointLines('# only comments\n\n'), [])
  assert.throws(() => parseOutpointLines('missing_colon'), /格式错误/)
  assert.throws(() => parseOutpointLines('deadbeef:0'), /txid 无效/)
  assert.throws(() => parseOutpointLines(`${txidB}:-1`), /vout 无效/)
  assert.throws(() => parseOutpointLines(`${txidB}:4294967296`), /vout 无效/)
})

test('parseUInt, parseU32, describeSequence and formatting helpers', () => {
  assert.equal(parseUInt('0'), 0)
  assert.equal(parseUInt('123456'), 123456)
  assert.equal(parseUInt('-1'), null)
  assert.equal(parseUInt('1.5'), null)

  assert.equal(parseU32('0xffffffff'), 0xffffffff)
  assert.equal(parseU32('0x0'), 0)
  assert.equal(parseU32('4294967295'), 0xffffffff)
  assert.equal(parseU32('4294967296'), null)
  assert.equal(parseU32('0x100000000'), null)

  assert.match(describeSequence(0xffffffff), /Final/)
  assert.match(describeSequence(0xfffffffe), /禁 RBF/)
  assert.match(describeSequence(0xfffffffd), /RBF/)
  assert.match(describeSequence(0x00000000), /ZERO/)
  assert.match(describeSequence(0x80000001), /无相对时间锁/)
  assert.match(describeSequence(144), /144 区块/)
  assert.match(describeSequence((1 << 22) | 10), /5120 秒/)

  assert.equal(formatBtc(0), '0.00000000 BTC')
  assert.equal(formatBtc(100_000_001), '1.00000001 BTC')
  assert.equal(formatBtc(-500), '-0.00000500 BTC')
  assert.equal(formatSats(1234567), '1,234,567 sat')
})

test('parseSigPlaceholderUi and formatSigPlaceholderUi roundtrip', () => {
  const pk = '02' + 'ab'.repeat(32)
  assert.equal(parseSigPlaceholderUi('deadbeef'), null)
  assert.deepEqual(parseSigPlaceholderUi(`@SIG:${pk.toUpperCase()}:ALLACP:cs=12`), {
    pubkey: pk.toUpperCase(),
    sighashSym: 'allacp',
    codesep: '12',
  })
  assert.equal(
    formatSigPlaceholderUi(pk.toUpperCase(), 'ALLACP', '12'),
    `@sig:${pk}:allacp:cs=12`,
  )
  assert.equal(formatSigPlaceholderUi(pk, ''), `@sig:${pk}`)
})
