// agent-release-gate: a prototype of mandate-aware credential release for AI agents.
// A vault releases a credential to an agent only after six checks, hands out a short-lived,
// tool-bound, single-use handle instead of the secret, and writes a signed, hash-chained receipt.
// Zero dependencies (node:crypto). Demo data only: never put real secrets in it.
import { createHash, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';

const canon = (v) =>
  Array.isArray(v) ? `[${v.map(canon).join(',')}]`
  : v && typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}`
  : JSON.stringify(v);
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const t = (iso) => Date.parse(iso);
const inFolder = (folders, item) => folders.some((f) => item === f || item.startsWith(f.endsWith('/') ? f : `${f}/`));
const subset = (child, parent) =>
  child.folders.every((f) => inFolder(parent.folders, f)) &&
  child.operations.every((o) => parent.operations.includes(o)) &&
  child.purposes.every((p) => parent.purposes.includes(p)) &&
  child.tools.every((x) => parent.tools.includes(x));

export const CHECKS = ['who', 'on_whose_behalf', 'within_what', 'still_valid_now', 'how_much', 'why'];

export class Vault {
  /** mode 'gate' = mandate-aware release; mode 'today' = trusts the requesting agent's own grant only. */
  constructor({ mode = 'gate' } = {}) {
    this.mode = mode;
    this.items = new Map();   // path -> { tool, secret }
    this.agents = new Map();  // id -> { owner, parent, grant, expiresAt, revokedAt, maxDepth, publicKey }
    this.limits = new Map();  // owner -> releases allowed per window
    this.receipts = [];
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    this.vaultKey = { publicKey, privateKey };
  }

  addItem(path, tool, secret) { this.items.set(path, { tool, secret }); }
  setOwnerLimit(owner, n) { this.limits.set(owner, n); }

  /** Register an agent owned by a person, with the vault folders it may use. */
  registerAgent(owner, id, grant, { expiresAt, maxDepth = 1 } = {}) {
    const keys = generateKeyPairSync('ed25519');
    this.agents.set(id, { owner, parent: null, grant, expiresAt, revokedAt: null, maxDepth, publicKey: keys.publicKey });
    return keys.privateKey;
  }

  /** An agent delegates part of its grant to a sub-agent. Mandate-aware vaults refuse widening here too. */
  delegate(parentId, childId, grant, { expiresAt, at } = {}) {
    const parent = this.agents.get(parentId);
    if (!parent) throw new Error(`unknown parent ${parentId}`);
    if (this.mode === 'gate' && !subset(grant, parent.grant)) {
      const reason = `within_what: ${childId} would get more than ${parentId}`;
      this.#append({
        at: at ?? new Date().toISOString(), planned_at: null, agent: parentId, owner: parent.owner, chain: this.chainOf(parentId).map((a) => [...this.agents.entries()].find(([, v]) => v === a)?.[0]),
        request: { item: grant.folders.join(','), operation: 'delegate', purpose: grant.purposes.join(','), tool: grant.tools.join(','), origin: 'agent' },
        decision: 'refused', checks: { within_what: 'fail' }, reasons: [reason], flagged: false, handle: null,
      });
      throw new Error(`delegation refused: ${childId} would get more than ${parentId}`);
    }
    const keys = generateKeyPairSync('ed25519');
    this.agents.set(childId, { owner: parent.owner, parent: parentId, grant, expiresAt: expiresAt ?? parent.expiresAt, revokedAt: null, maxDepth: 0, publicKey: keys.publicKey });
    return keys.privateKey;
  }

  /** Register a grant the vault did not issue (models a forged or self-asserted token). */
  forgeAgent(owner, id, parentId, grant) {
    const keys = generateKeyPairSync('ed25519');
    this.agents.set(id, { owner, parent: parentId, grant, expiresAt: null, revokedAt: null, maxDepth: 0, publicKey: keys.publicKey, forged: true });
    return keys.privateKey;
  }

  revoke(id, at) { this.agents.get(id).revokedAt = at; }

  chainOf(id) {
    const chain = [];
    let a = this.agents.get(id);
    while (a) { chain.unshift(a); a = a.parent ? this.agents.get(a.parent) : null; }
    return chain;
  }

  /** An agent asks for a credential. `signature` proves it holds its key. */
  request(req, agentPrivateKey) {
    const payload = canon({ agent: req.agent, item: req.item, operation: req.operation, purpose: req.purpose, tool: req.tool, at: req.at });
    const signature = sign(null, Buffer.from(payload), agentPrivateKey);
    const agent = this.agents.get(req.agent);
    const checks = {};
    const why = [];
    const fail = (k, msg) => { checks[k] = 'fail'; why.push(`${k}: ${msg}`); };
    for (const k of CHECKS) checks[k] = 'pass';

    // 1 Who
    if (!agent || !verify(null, Buffer.from(payload), agent.publicKey, signature)) fail('who', 'agent identity not proven');
    const item = this.items.get(req.item);
    const chain = agent ? this.chainOf(req.agent) : [];
    const own = this.mode === 'today' ? chain.slice(-1) : chain; // today: only the requesting agent's own grant

    // 2 On whose behalf
    if (this.mode === 'gate') {
      if (chain.some((a) => a.forged)) fail('on_whose_behalf', 'grant not issued by the vault (self-asserted)');
      for (let i = 1; i < chain.length; i++) if (!subset(chain[i].grant, chain[i - 1].grant)) fail('on_whose_behalf', 'a link claims more than its parent');
      const depth = chain.length - 1;
      if (chain[0] && depth > chain[0].maxDepth) fail('within_what', `delegated ${depth} hops; owner allowed ${chain[0].maxDepth}`);
    }
    // 3 Within what
    if (!item) fail('within_what', 'no such item');
    else {
      const outside = (a) => { const g = a.grant; return !inFolder(g.folders, req.item) || !g.operations.includes(req.operation) || !g.purposes.includes(req.purpose) || !g.tools.includes(req.tool); };
      if (agent && outside(agent)) fail('within_what', `outside ${req.agent}'s own grant`);
      else if (own.some(outside)) fail('within_what', 'outside the grant of an agent above it in the chain');
      if (item.tool !== req.tool) fail('within_what', `credential is bound to ${item.tool}, not ${req.tool}`);
    }
    // 4 Still valid now (evaluated at release time, not when the task was planned)
    for (const a of own) {
      if (a.expiresAt && t(req.at) >= t(a.expiresAt)) { fail('still_valid_now', 'a grant in the chain has expired'); break; }
      if (a.revokedAt && t(a.revokedAt) <= t(req.at)) { fail('still_valid_now', 'a grant in the chain was revoked'); break; }
    }
    // 5 How much (per owner across all their agents in gate mode; per agent today)
    const owner = agent?.owner;
    const limit = this.limits.get(owner);
    if (limit !== undefined) {
      const used = this.receipts.filter((r) => r.decision === 'released' && (this.mode === 'gate' ? r.owner === owner : r.agent === req.agent)).length;
      if (used >= limit) fail('how_much', this.mode === 'gate' ? `owner ${owner} at limit ${limit}` : `agent at limit ${limit}`);
    }
    // 6 Why: never released because of content; requests from untrusted content are flagged
    const flagged = req.origin === 'untrusted_content';

    const released = Object.values(checks).every((v) => v === 'pass');
    const handle = released ? { id: `hx_${randomBytes(6).toString('hex')}`, tool: req.tool, expires: new Date(t(req.at) + 5 * 60_000).toISOString(), uses: 1 } : null;
    const receipt = this.#append({
      at: req.at, planned_at: req.plannedAt ?? null, agent: req.agent, owner, chain: chain.map((a) => [...this.agents.entries()].find(([, v]) => v === a)?.[0]),
      request: { item: req.item, operation: req.operation, purpose: req.purpose, tool: req.tool, origin: req.origin ?? 'agent' },
      decision: released ? 'released' : 'refused', checks, reasons: why, flagged, handle: handle && { id: handle.id, tool: handle.tool, expires: handle.expires, uses: 1 },
    });
    return { released, handle, checks, reasons: why, flagged, receipt };
  }

  #append(body) {
    const prev = this.receipts.at(-1)?.hash ?? '0'.repeat(64);
    const unsigned = { seq: this.receipts.length + 1, ...body, prev };
    const hash = sha256(canon(unsigned));
    const sig = sign(null, Buffer.from(hash), this.vaultKey.privateKey).toString('base64');
    const r = { ...unsigned, hash, sig };
    this.receipts.push(r);
    return r;
  }

  /** Recompute the hash chain and every signature. Returns the first broken sequence number, or null. */
  verifyLog(receipts = this.receipts) {
    let prev = '0'.repeat(64);
    for (const r of receipts) {
      const { hash, sig, ...unsigned } = r;
      if (unsigned.prev !== prev || sha256(canon(unsigned)) !== hash || !verify(null, Buffer.from(hash), this.vaultKey.publicKey, Buffer.from(sig, 'base64'))) return r.seq;
      prev = hash;
    }
    return null;
  }

  /** Answer the post-incident questions for one owner from the receipts alone. */
  investigate(owner) {
    const rs = this.receipts.filter((r) => r.owner === owner);
    return rs.map((r) => ({
      seq: r.seq, at: r.at.slice(11, 16), agent: r.agent, via: r.chain.join(' > '), item: r.request.operation === 'delegate' ? `delegate ${r.request.item}` : r.request.item,
      tool: r.request.tool, purpose: r.request.purpose, decision: r.decision,
      why: [r.reasons[0], r.flagged ? 'FLAGGED: request came from email or web content' : null].filter(Boolean).join(' · '),
    }));
  }
}
