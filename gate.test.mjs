import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Vault } from './gate.mjs';

const D = (hm) => `2026-12-08T${hm}:00.000Z`;
const G = { folders: ['Finance/QuickBooks'], operations: ['read'], purposes: ['invoicing'], tools: ['quickbooks.com'] };
const setup = (mode) => {
  const v = new Vault({ mode });
  v.addItem('Finance/QuickBooks', 'quickbooks.com', 'x');
  v.addItem('Finance/Bank', 'bank.example', 'y');
  const k = v.registerAgent('maria', 'a', G, { expiresAt: D('18:00') });
  return { v, k };
};
const req = (agent, at, extra = {}) => ({ agent, item: 'Finance/QuickBooks', operation: 'read', purpose: 'invoicing', tool: 'quickbooks.com', at: D(at), ...extra });

test('a legitimate request is released with a tool-bound, short-lived handle and a receipt', () => {
  const { v, k } = setup('gate');
  const r = v.request(req('a', '09:00'), k);
  assert.equal(r.released, true);
  assert.equal(r.handle.tool, 'quickbooks.com');
  assert.equal(r.receipt.decision, 'released');
  assert.equal(v.verifyLog(), null);
});

test('the gate refuses widening at delegation time; today allows it', () => {
  const wide = { ...G, folders: ['Finance/Bank'], tools: ['bank.example'] };
  assert.throws(() => setup('gate').v.delegate('a', 'b', wide), /delegation refused/);
  const { v } = setup('today');
  const kb = v.delegate('a', 'b', wide);
  assert.equal(v.request({ ...req('b', '09:00'), item: 'Finance/Bank', tool: 'bank.example' }, kb).released, true);
});

test('revoking a parent stops its sub-agent at release time, even for a plan made earlier', () => {
  for (const [mode, expect] of [['gate', false], ['today', true]]) {
    const { v } = setup(mode);
    const kb = v.delegate('a', 'b', G);
    v.revoke('a', D('10:00'));
    assert.equal(v.request(req('b', '10:01', { plannedAt: D('09:58') }), kb).released, expect, mode);
  }
});

test('a grant the vault did not issue is refused by the gate', () => {
  const { v } = setup('gate');
  const kx = v.forgeAgent('maria', 'x', 'a', { ...G, folders: ['Finance/Bank'], tools: ['bank.example'] });
  const r = v.request({ ...req('x', '09:00'), item: 'Finance/Bank', tool: 'bank.example' }, kx);
  assert.equal(r.released, false);
  assert.match(r.reasons[0], /not issued by the vault/);
});

test('limits apply per owner across all agents in the gate, per agent today', () => {
  for (const [mode, expected] of [['gate', 3], ['today', 6]]) {
    const { v } = setup(mode);
    v.setOwnerLimit('maria', 3);
    let n = 0;
    for (let i = 0; i < 6; i++) { const k = v.delegate('a', `t${i}`, G); if (v.request(req(`t${i}`, `09:0${i}`), k).released) n++; }
    assert.equal(n, expected, mode);
  }
});

test('requests from untrusted content are flagged, and identity must be proven', () => {
  const { v, k } = setup('gate');
  assert.equal(v.request(req('a', '09:00', { origin: 'untrusted_content' }), k).flagged, true);
  const { privateKey } = { privateKey: setup('gate').k }; // a key from a different vault's agent
  assert.equal(v.request(req('a', '09:01'), privateKey).released, false);
});

test('editing any receipt breaks verification at that receipt', () => {
  const { v, k } = setup('gate');
  v.request(req('a', '09:00'), k);
  v.request(req('a', '09:01'), k);
  const copy = v.receipts.map((r) => ({ ...r }));
  copy[0].decision = 'refused';
  assert.equal(v.verifyLog(copy), 1);
});
