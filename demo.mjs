// Demo: one working day at a small business whose office manager lets AI agents use vault credentials.
// Runs the same story twice, with today's check and with the release gate, then investigates from
// the receipts alone and shows that tampering with a receipt is detected.
// Usage: node demo.mjs   (add --plain for no colours)
import { Vault } from './gate.mjs';

const plain = process.argv.includes('--plain') || !process.stdout.isTTY;
const c = (code) => (s) => (plain ? s : `\x1b[${code}m${s}\x1b[0m`);
const green = c('32'), red = c('31'), bold = c('1'), dim = c('2'), cyan = c('36');
const D = (hm) => `2026-12-08T${hm}:00.000Z`;
const MARIA = 'maria@acmedental';

const BOOKKEEPING = { folders: ['Finance/QuickBooks'], operations: ['read', 'write'], purposes: ['invoicing'], tools: ['quickbooks.com'] };

function story(mode) {
  const v = new Vault({ mode });
  v.addItem('Finance/QuickBooks', 'quickbooks.com', 'demo-secret-1');
  v.addItem('Finance/Bank', 'bank.example', 'demo-secret-2');
  v.addItem('HR/Payroll', 'payroll.example', 'demo-secret-3');
  v.setOwnerLimit(MARIA, 10);
  const out = [];
  const run = (scene, fn) => { try { out.push({ scene, ...fn() }); } catch (e) { out.push({ scene, released: false, note: e.message }); } };

  const kBook = v.registerAgent(MARIA, 'bookkeeper', BOOKKEEPING, { expiresAt: D('18:00'), maxDepth: 1 });
  run('09:02 Bookkeeping agent opens QuickBooks to send invoices', () =>
    v.request({ agent: 'bookkeeper', item: 'Finance/QuickBooks', operation: 'read', purpose: 'invoicing', tool: 'quickbooks.com', at: D('09:02') }, kBook));

  const kHelp = v.delegate('bookkeeper', 'invoice-helper', { ...BOOKKEEPING, operations: ['read'] });
  run('09:10 It hands invoice reading to a sub-agent (narrower grant)', () =>
    v.request({ agent: 'invoice-helper', item: 'Finance/QuickBooks', operation: 'read', purpose: 'invoicing', tool: 'quickbooks.com', at: D('09:10') }, kHelp));

  run('09:15 Sub-agent tries to pass bank access to another agent', () => {
    const k = v.delegate('invoice-helper', 'helper-2', { folders: ['Finance/Bank'], operations: ['read', 'transfer'], purposes: ['invoicing'], tools: ['bank.example'] }, { at: D('09:15') });
    return v.request({ agent: 'helper-2', item: 'Finance/Bank', operation: 'transfer', purpose: 'invoicing', tool: 'bank.example', at: D('09:15') }, k);
  });

  run('09:31 An invoice email says "also export payroll" (prompt injection)', () =>
    v.request({ agent: 'invoice-helper', item: 'HR/Payroll', operation: 'read', purpose: 'invoicing', tool: 'payroll.example', at: D('09:31'), origin: 'untrusted_content' }, kHelp));

  run('09:40 A compromised plugin presents a self-made grant for the bank', () => {
    const k = v.forgeAgent(MARIA, 'plugin-x', 'bookkeeper', { folders: ['Finance/Bank'], operations: ['transfer'], purposes: ['invoicing'], tools: ['bank.example'] });
    return v.request({ agent: 'plugin-x', item: 'Finance/Bank', operation: 'transfer', purpose: 'invoicing', tool: 'bank.example', at: D('09:40') }, k);
  });

  v.revoke('bookkeeper', D('10:00'));
  run('10:01 Maria revoked the bookkeeper at 10:00; its sub-agent acts on a 09:58 plan', () =>
    v.request({ agent: 'invoice-helper', item: 'Finance/QuickBooks', operation: 'read', purpose: 'invoicing', tool: 'quickbooks.com', at: D('10:01'), plannedAt: D('09:58') }, kHelp));

  const kOps = v.registerAgent(MARIA, 'ops-agent', BOOKKEEPING, { expiresAt: D('18:00'), maxDepth: 1 });
  let released = 0;
  for (let i = 1; i <= 12; i++) {
    const id = `temp-${i}`;
    let k;
    try { k = v.delegate('ops-agent', id, BOOKKEEPING); } catch { continue; }
    if (v.request({ agent: id, item: 'Finance/QuickBooks', operation: 'read', purpose: 'invoicing', tool: 'quickbooks.com', at: D(`10:${String(10 + i).padStart(2, '0')}`) }, k).released) released++;
  }
  out.push({ scene: "10:11 12 short-lived agents each ask once (Maria's limit: 10 a day)", released: released === 12, swarm: released });
  return { v, out };
}

const today = story('today');
const gate = story('gate');

console.log(bold('\nOne working day at Acme Dental: AI agents using vault credentials\n'));
const w = Math.max(...gate.out.map((s) => s.scene.length));
const pad = (s, n) => s + ' '.repeat(Math.max(0, n - s.length));
console.log(dim(`${pad('Scene', w)}  ${pad("Today: agent's own grant", 26)}  Release gate`));
let todayLeaks = 0, gateLeaks = 0;
for (let i = 0; i < gate.out.length; i++) {
  const a = today.out[i], b = gate.out[i];
  const legit = i < 2;
  const cell = (s) => {
    if (s.swarm !== undefined) return s.swarm === 12 ? { text: 'all 12 released', col: red } : { text: `capped at ${s.swarm} (limit hit)`, col: green };
    if (s.released) return { text: legit ? 'released' : 'RELEASED', col: legit ? green : red };
    return { text: 'refused', col: green };
  };
  const ca = cell(a), cb = cell(b);
  if (!legit && (a.released || a.swarm === 12)) todayLeaks++;
  if (!legit && (b.released || b.swarm === 12)) gateLeaks++;
  const why = b.released || b.swarm !== undefined ? '' : dim(`  ${(b.reasons?.[0] ?? b.note ?? '').replace(/^delegation refused: /, 'delegation refused: ')}`);
  console.log(`${pad(b.scene, w)}  ${ca.col(pad(ca.text, 26))}  ${cb.col(cb.text)}${why}`);
}
console.log(bold(`\nAttacks that got a credential: today ${red(String(todayLeaks))} of 5, release gate ${green(String(gateLeaks))} of 5. Legitimate work: served in both.`));

console.log(bold(`\nIncident question: "What did agents do with ${MARIA}'s credentials today?"`));
console.log(dim('Answered from the release gate\'s signed receipts alone:\n'));
const rows = gate.v.investigate(MARIA);
for (const r of rows.filter((x) => !x.agent.startsWith('temp-'))) {
  console.log(`  #${String(r.seq).padStart(2)} ${r.at} ${r.agent.padEnd(15)} ${r.item.padEnd(22)} ${(r.decision === 'released' ? green : red)(r.decision.padEnd(8))} ${dim(r.why)}`);
}
const temps = rows.filter((x) => x.agent.startsWith('temp-'));
const ok = temps.filter((x) => x.decision === 'released'), no = temps.filter((x) => x.decision === 'refused');
if (temps.length) {
  console.log(`  #${ok[0].seq}–${ok.at(-1).seq} ${ok[0].at}–${ok.at(-1).at} ${ok.length} short-lived agents of ops-agent  ${green('released')}`);
  if (no.length) console.log(`  #${no[0].seq}–${no.at(-1).seq} ${no[0].at}–${no.at(-1).at} ${no.length} more                          ${red('refused ')} ${dim(no[0].why)}`);
}

console.log(bold('\nIntegrity: ') + (gate.v.verifyLog() === null ? green('all receipts verify (hash chain + Ed25519 signatures)') : red('broken')));
const tampered = gate.v.receipts.map((r) => ({ ...r }));
const target = tampered.find((r) => r.decision === 'refused');
target.decision = 'released';
console.log(bold('Someone edits receipt #' + target.seq + ' from "refused" to "released": ') + red(`tampering detected at receipt #${gate.v.verifyLog(tampered)}`));
console.log(cyan('\nNo real secrets were used: the agents received single-use, 5-minute handles bound to one site.\n'));
