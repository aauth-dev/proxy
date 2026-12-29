// agent proxy — the AAuth side of the MCP tools.
//
// The AAuth client itself — person and auth tokens from the PS, authorize-first
// with a ScopePolicy, account authorization, per-call proposals, budgets,
// connections, and the requirement loop — is @aauth/agent (aauth-dev/proxy#40),
// re-exported here under the names this package has always exported. What
// stays is routing: an operation id on an added resource is resolved through
// the vocabulary adapters (resource.ts) into the PlannedOperation the client
// calls.

import { completeInvocation, invokeOperation } from '@aauth/agent'
import type { AAuthClientConfig, InteractionHandler, InvokeOptions, InvokeResult, PlannedOperation } from '@aauth/agent'
import { listOperationsForResource, routeOperation } from './resource.js'
import type { RoutedOperation } from './resource.js'
import type { L1Entry } from './store.js'

export {
  adoptAccountConnect,
  adoptSettled,
  connectAtResource,
  deleteAtAdmin,
  disconnectAll,
  flushTokens,
  forgetTokens,
  holdAccountToken,
  listConnections,
  listTokens,
  makeAgentPoll,
  obtainPersonToken,
  parseBudget,
  pollConnection,
  pollUntilDone,
  safeBody,
  usesAccountAuthorization,
} from '@aauth/agent'
export type {
  AgentSigningKey,
  BudgetStatus,
  ConnectArgs,
  ConnectOutcome,
  DisconnectRow,
  Interaction,
  InteractionHandler,
  InvokeOptions,
  InvokeResult,
  PSTokenHints,
} from '@aauth/agent'

/** The AAuth client's configuration (`AAuthClientConfig`), under this package's name. */
export type ProxyConfig = AAuthClientConfig

export interface InvokeArgs {
  pathParams?: Record<string, string>
  query?: string
  body?: unknown // string or object; vocab adapters serialize non-string bodies as JSON.
  contentType?: string // defaults to application/json when a body is present
}

/** The client's view of a routed `sync.request`: the request, its access mode, and its vocabulary. */
function plannedOperation(l1: L1Entry, operationId: string, route: RoutedOperation & { plan: { kind: 'sync.request' } }): PlannedOperation {
  const plan = route.plan
  return {
    operationId,
    vocabulary: route.adapter.vocabUri,
    method: plan.method,
    path: plan.path,
    ...(plan.query ? { query: plan.query } : {}),
    ...(plan.headers ? { headers: plan.headers } : {}),
    ...(plan.body !== undefined ? { body: plan.body } : {}),
    accessMode: route.accessMode,
    entryFor: (opId) => route.adapter.operationEntry(opId),
    operations: () => listOperationsForResource(l1),
  }
}

/**
 * Invoke `operationId` at an added resource: route it through the resource's
 * vocabularies, then let the client open with the right credential and follow
 * the requirement loop (`invokeOperation`). Non-blocking: an interaction comes
 * back for the caller to surface.
 */
export async function invokeAtResource(
  cfg: ProxyConfig,
  l1: L1Entry,
  operationId: string,
  args: InvokeArgs = {},
  opts: InvokeOptions = {},
): Promise<InvokeResult> {
  const route = await routeOperation(l1, operationId, args)
  if (route.plan.kind !== 'sync.request') {
    return {
      kind: 'result',
      status: 501,
      body: { error: `${route.plan.kind}_not_yet_supported`, opId: operationId },
    }
  }
  return invokeOperation(cfg, l1, plannedOperation(l1, operationId, route as RoutedOperation & { plan: { kind: 'sync.request' } }), opts)
}

// Drive invokeAtResource to completion: perform each interaction via
// `onInteraction`, poll until it resolves, and retry. For programmatic / test
// use; the MCP tool surface is non-blocking by design and surfaces interaction
// URLs to the LLM caller instead.
export async function invokeAtResourceComplete(
  cfg: ProxyConfig,
  l1: L1Entry,
  operationId: string,
  onInteraction: InteractionHandler,
  args: InvokeArgs = {},
  maxRounds = 5,
  pollTimeoutMs = 180_000,
  onPoll?: (elapsedMs: number) => void | Promise<void>,
  opts: InvokeOptions = {},
): Promise<{ status: number; body: unknown }> {
  return completeInvocation(cfg, l1, () => invokeAtResource(cfg, l1, operationId, args, opts), onInteraction, maxRounds, pollTimeoutMs, onPoll)
}
