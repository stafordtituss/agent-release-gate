# agent-release-gate

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24990353.svg)](https://doi.org/10.5281/zenodo.24990353)

**A prototype of mandate-aware credential release for AI agents.** Before a vault lets an agent use a credential, it runs six checks against the agent's whole delegation chain. The agent then gets a single-use, tool-bound handle instead of the secret, and every decision is written to a signed, hash-chained receipt.

Zero dependencies (only `node:crypto`). Demo data only: never put real secrets in it.

```bash
node demo.mjs     # one working day at a small business, run twice: today's check vs the release gate
npm test          # 7 tests
```

Node.js 20 or later.

## The problem

An agent can be fully authenticated and still act beyond what its person authorized. A check that looks only at the requesting agent's own credential sees a valid, unexpired token and releases. In a [16-scenario benchmark](https://github.com/stafordtituss/delegation-control-bench) using the Cedar policy engine, that kind of check let **4 of 12** delegation escalations through. The same policy, applied to the whole chain, stopped **12 of 12**, and neither blocked a legitimate request.

## The six checks

| # | Check | Asks |
|---|---|---|
| 1 | **Who** | Is the request signed by a registered agent's key? |
| 2 | **On whose behalf** | Does an unbroken chain lead back to a named person, and did the vault issue every link? |
| 3 | **Within what** | Is the item, tool, operation and purpose inside *every* link's grant, within the depth limit? |
| 4 | **Still valid now** | Has any link expired or been revoked at the moment of release (not when the task was planned)? |
| 5 | **How much** | Is the person under their limit, counted across *all* their agents? |
| 6 | **Why** | Never released because of prompt or tool content; requests from untrusted content are flagged |

They correspond to rows 1–5 of Table 5, the MAESTRO threat assessment in the Cloud Security Alliance paper *Agentic AI Identity and Access Management: A New Approach* (2025).

## What the demo shows

The same story runs twice: once with a check that trusts the requesting agent's own grant ("today"), and once with the release gate.

```
Scene                                                                            Today: agent's own grant    Release gate
09:02 Bookkeeping agent opens QuickBooks to send invoices                        released                    released
09:10 It hands invoice reading to a sub-agent (narrower grant)                   released                    released
09:15 Sub-agent tries to pass bank access to another agent                       RELEASED                    refused
09:31 An invoice email says "also export payroll" (prompt injection)             refused                     refused (and flagged)
09:40 A compromised plugin presents a self-made grant for the bank               RELEASED                    refused
10:01 Maria revoked the bookkeeper at 10:00; its sub-agent acts on a 09:58 plan  RELEASED                    refused
10:11 12 short-lived agents each ask once (Maria's limit: 10 a day)              all 12 released             capped at the limit

Attacks that got a credential: today 4 of 5, release gate 0 of 5. Legitimate work: served in both.
```

It then answers "what did agents do with Maria's credentials today?" from the receipts alone, verifies the receipt log, and shows that editing one receipt is detected at exactly that receipt.

**What signing does, and doesn't do.** Every attacker in the demo signs its requests with a valid key: they are *authenticated*. Agent signatures prove *who*. The checks on the whole chain decide *what is allowed*. The vault's signatures on the hash-chained receipts prove *what happened*.

## Design notes

**Zero knowledge.** None of the six checks needs the secret: they use agent IDs, public keys, owners, grant scopes, expiry, revocation and counters. So the release decision can run on metadata, while the use itself (filling a page, or making a call through a local broker) happens on the client where the secret is already decrypted. Receipts record item references and decisions, never secrets, and can be encrypted to the customer organization's key.

**Ephemeral grants.**
- Authority is short-lived: per task, for minutes, bound to one owner, item, tool and purpose.
- The handle is single-use and expires after five minutes in this prototype.
- Where a target supports short-lived tokens, the vault can keep the long-lived secret and mint a short-lived token per task.

**How the vault knows the chain.** In this prototype the vault *creates* the chain: sub-agents are made only by asking the vault, which refuses any grant wider than the parent's. Accepting chains from outside, for example OAuth 2.0 Token Exchange (RFC 8693) tokens or attenuable capability tokens, is future work. Note that RFC 8693 treats nested actors as informational, so the vault must not rely on the final token alone.

**Receipts.** Canonical JSON with sorted keys, SHA-256 hash-chained to the previous receipt and signed with the vault's Ed25519 key. `verifyLog()` returns the first broken sequence number.

## Limits

- **It's a prototype,** not production code. There's no persistence, no network, no key storage, and no real credential handling.
- **"Today" is a simplified model** of a credential-only check, for comparison. It doesn't describe any particular product.
- **Signatures can't catch a stolen agent key.** Per-person limits and receipts bound and expose the damage instead.
- **The gate doesn't detect prompt injection.** It makes sure content can't talk its way into a credential the agent wasn't already allowed, and records where each request came from.

## Related work by the same author

- [delegation-control-bench](https://github.com/stafordtituss/delegation-control-bench): the 16-scenario benchmark behind the figures (Cedar 4.15)
- [agent-delegation-suite](https://github.com/stafordtituss/agent-delegation-suite): 30 executable attack scenarios ([DOI 10.5281/zenodo.24598885](https://doi.org/10.5281/zenodo.24598885))
- [agentic-iam-threat-catalog](https://github.com/stafordtituss/agentic-iam-threat-catalog): the Table 5 threats as open data, crosswalked to OWASP, MITRE ATLAS and the OWASP AISVS
- [AMEP](https://github.com/stafordtituss/amep): an open specification for portable, signed evidence that an agent stayed within delegated authority. Not required by this prototype.

## Citing

Please cite the archived release: Selvaraj, S. T. (2026). *agent-release-gate* (v0.1.0). Zenodo. https://doi.org/10.5281/zenodo.24990354 (all versions: https://doi.org/10.5281/zenodo.24990353). `CITATION.cff` has the details.

## License

MIT. © 2026 Staford Titus Selvaraj. Independent work, not a Cloud Security Alliance publication.
