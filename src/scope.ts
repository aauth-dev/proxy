// How much access to ask for when the agent authorizes at a resource.
//
// The agent holds one auth token per (resource, account, mission) (tokens.ts).
// When it has none, or the one it has does not grant the operation it is about
// to call, it goes to the resource's authorization endpoint and declares
// operations in `r3_operations`. A ScopePolicy decides which.
//
// Whatever the policy returns, the agent also asks for what it needs: the
// operation being invoked and, when it is growing a held token or renewing one
// that lapsed while in use, every operation that token granted. A policy only
// ever ADDS. The default adds nothing: start with the one operation, grow on
// demand, and start over from one once the token has lapsed idle.
//
// The hook is here so the agent can be smarter later without touching the
// flow: every read operation on first use, or a set predicted from what this
// key held before (`lapsed`).
//
// Not consulted at a resource that publishes `connection` (account
// authorization, agent.ts): the agent asks there to act for an account, never
// declares `r3_operations`, and the upstream enforces the scopes the person
// granted it.

import { minimalScope as clientMinimalScope } from '@aauth/agent'
import type { ScopeRequest as ClientScopeRequest } from '@aauth/agent'
import type { L1Entry } from './store.js'
import type { OpSummary } from './vocab/types.js'

// The policy hook itself lives in @aauth/agent (aauth-dev/proxy#40). Here it
// is typed for this package's hosts: the resource is the L1 entry, and the
// operations are the vocabulary adapters' summaries.

export interface ScopeRequest extends Omit<ClientScopeRequest, 'resource' | 'operations'> {
  resource: L1Entry
  /** The resource's operations with their effective access modes. Fetched only when called. */
  operations(): Promise<OpSummary[]>
}

/** Operations to declare beyond the ones the agent needs. May return the needed ones too; duplicates are removed. */
export type ScopePolicy = (req: ScopeRequest) => Array<Record<string, string>> | Promise<Array<Record<string, string>>>

/** The default: nothing beyond what the call needs. */
export const minimalScope: ScopePolicy = clientMinimalScope
