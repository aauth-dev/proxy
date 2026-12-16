// Account authorization (contract of 2026-12-14). A resource that publishes
// `connection` and an authorization endpoint gets `POST authorization_endpoint
// { account?, scope? }` — never `r3_operations` — and the auth token the PS
// issues for it is held per (resource, account, mission) and presented on
// every call. A 401 `requirement=auth-token` carrying an account resource
// token goes to the PS and the call is retried; a per-call proposal is
// presented once, as before. connect_resources, list_resources and
// delete_resource use the same endpoint (POST / GET / DELETE), falling back to
// the connection collection on 404 / 405. Resources that publish no
// `connection` keep the R3 path.

import { describe, it, expect, vi, beforeEach } from 'vitest'
import type { L1Entry, L1Store } from '../store.js'
import type { ProxyConfig } from '../agent.js'

const mockSignedFetch = vi.fn()
vi.mock('@hellocoop/httpsig', () => ({ fetch: mockSignedFetch }))

const mockRouteOperation = vi.fn()
vi.mock('../resource.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../resource.js')>()
  return { ...real, routeOperation: mockRouteOperation }
})

const { connectAtResource, disconnectAll, invokeAtResource, listConnections, listTokens, usesAccountAuthorization } = await import('../agent.js')
const { McpServer, InMemoryTransport } = await import('@modelcontextprotocol/server')
const { Client } = await import('@modelcontextprotocol/client')
const { buildProxyTools } = await import('../tools.js')

const VOCAB = 'urn:aauth:vocabulary:openapi'
const PS = 'https://ps.example'
const RES = 'https://res.example'
const AUTHORIZE = `${RES}/authorize`
const CONNECTIONS = `${RES}/connections`
const PS_METADATA = {
  issuer: PS,
  auth_token_endpoint: `${PS}/token`,
  person_token_endpoint: `${PS}/person`,
  interaction_endpoint: `${PS}/auth`,
}

const now = () => Math.floor(Date.now() / 1000)
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url')
const jwt = (typ: string, claims: Record<string, unknown>) => `${b64({ alg: 'Ed25519', typ })}.${b64(claims)}.sig`
const claims = (token: string) => JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString()) as Record<string, unknown>
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } })

const AGENT_TOKEN = jwt('aa-agent+jwt', { iss: 'https://agent.example', ps: PS })

const CONNECTION = {
  endpoint: CONNECTIONS,
  upstream_name: 'Google',
  account_description: 'Google account email address',
  scopes: [{ scope: 'gmail.readonly', default: true }, { scope: 'gmail.send' }],
}

/** A nameable connection resource (Google). `opaque` drops account_description (Slack, HubSpot). */
function l1(overrides: Partial<L1Entry> = {}, opaque = false): L1Entry {
  return {
    resource: 'res.example',
    origin: RES,
    issuer: RES,
    name: 'Gmail',
    description: 'test',
    access_mode: 'person-token',
    authorization_endpoint: AUTHORIZE,
    interaction_endpoint: `${RES}/connect`,
    connection: opaque ? { endpoint: CONNECTIONS, upstream_name: 'Slack' } : CONNECTION,
    ...(opaque ? {} : { account_description: CONNECTION.account_description }),
    picked_vocabs: [{ vocabUri: VOCAB, docUrl: `${RES}/openapi.json` }],
    added: '2026-12-14T00:00:00.000Z',
    meta_expires_at: Date.now() + 3_600_000,
    ...overrides,
  }
}

const config = (overrides: Partial<ProxyConfig> = {}): ProxyConfig => ({
  psUrl: PS,
  agentPrivateJwk: { kty: 'OKP', crv: 'Ed25519', alg: 'Ed25519', x: 'AAAA', d: 'BBBB' } as never,
  agentToken: AGENT_TOKEN,
  ...overrides,
})

type Call = { url: string; method: string; body?: Record<string, unknown>; jwt?: string }

/**
 * A fake PS and connection resource, routed by URL.
 *
 * The resource: POST /authorize answers an account resource token (a JWT, so
 * the agent can tell it from a proposal) — with `interaction_code` when the
 * account is not connected, a scope asked for is not held, or no account is
 * named. GET /authorize lists `accounts`; DELETE removes one. The API serves
 * an account token (an auth token with `account` and no `r3_s256`); an
 * `irreversible` operation answers it with a per-call proposal; a token in
 * `stale` draws an account challenge naming it (`presented_jti`, a vend
 * outcome); a token in `dead` draws an account challenge naming the person
 * token the resource last verified (the account token expired or revoked).
 * `staleIssued` marks the nth account token the PS issues stale on arrival.
 *
 * The PS: refuses a resource token whose `presented_jti` is not the
 * `presented_token`'s jti. An account resource token without
 * `interaction_code` is issued at once; with one, 202 with an interaction
 * whose pending settles with the auth token for `picks` (the account the
 * person connected at the upstream).
 */
function world(opts: {
  accounts?: Array<{ account: string; label?: string; scope: string }>
  authorizeGet?: number
  authorizeDelete?: number
  authorizeError?: { status: number; body: unknown }
  irreversible?: string[]
  picks?: string
  ttl?: number
  staleIssued?: number[]
  /** The first person token request waits on the person (202 + interaction). */
  personInteraction?: boolean
} = {}) {
  const calls: Call[] = []
  const stale = new Set<string>()
  const revoked = new Set<string>()
  const dead = new Set<string>()
  let lastPersonJti: string | undefined
  let accountTokens = 0
  const accounts = opts.accounts ?? []
  const pending = new Map<string, Record<string, unknown>>()
  const personPending = new Set<string>()
  let personAsked = 0
  let n = 0

  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => json(PS_METADATA))
  mockRouteOperation.mockImplementation(async (_l1: L1Entry, opId: string) => ({
    adapter: { vocabUri: VOCAB, operationEntry: (id: string) => ({ operationId: id }) },
    plan: { kind: 'sync.request', method: 'GET', path: `/v1/${opId}`, query: '' },
    annotations: {},
    accessMode: opts.irreversible?.includes(opId) ? 'per-call' : opId.startsWith('send') ? 'auth-token' : 'person-token',
  }))

  const issue = (rt: Record<string, unknown>, account: unknown) => {
    n++
    const id = typeof account === 'object' && account ? (account as { id: string }).id : account
    if (typeof rt.r3_s256 !== 'string') {
      accountTokens++
      if (opts.staleIssued?.includes(accountTokens)) stale.add(`at${n}`)
    }
    return jwt('aa-auth+jwt', {
      jti: `at${n}`,
      iat: now(),
      exp: now() + (opts.ttl ?? 3000),
      ...(id ? { account: id } : {}),
      ...(typeof rt.r3_s256 === 'string' ? { r3_s256: rt.r3_s256 } : {}),
    })
  }

  mockSignedFetch.mockImplementation(async (url: string, init: { method?: string; body?: string; signatureKey?: { jwt?: string } }) => {
    const method = init.method ?? 'GET'
    const body = init.body ? (JSON.parse(init.body) as Record<string, unknown>) : undefined
    const presented = init.signatureKey?.jwt
    calls.push({ url, method, ...(body ? { body } : {}), ...(presented ? { jwt: presented } : {}) })

    if (url === PS_METADATA.person_token_endpoint) {
      n++
      personAsked++
      if (opts.personInteraction && personAsked === 1) {
        const code = `PS-PT${n}`
        personPending.add(code)
        return json({}, 202, { 'aauth-requirement': `requirement=interaction; code="${code}"`, location: `${PS}/pending/${code}` })
      }
      return json({ person_token: jwt('aa-person+jwt', { jti: `pt${n}`, exp: now() + 3600 }), expires_in: 3600 })
    }
    if (url === AUTHORIZE && method === 'POST') {
      if (opts.authorizeError) return json(opts.authorizeError.body, opts.authorizeError.status)
      const account = body?.account as string | undefined
      const row = accounts.find((a) => a.account === account)
      const wanted = typeof body?.scope === 'string' ? body.scope.split(' ') : []
      const held = row ? row.scope.split(' ') : []
      const interact = !row || wanted.some((s) => !held.includes(s))
      lastPersonJti = claims(presented!).jti as string
      n++
      return json({
        resource_token: jwt('aa-resource+jwt', {
          jti: `rt${n}`,
          presented_jti: lastPersonJti,
          ...(account ? { account: row?.label ? { id: account, label: row.label } : account } : {}),
          ...(interact ? { interaction_code: `IC${n}` } : {}),
        }),
      })
    }
    if (url === AUTHORIZE && method === 'GET') {
      if (opts.authorizeGet) return json({ error: 'not_found' }, opts.authorizeGet)
      return json({ accounts })
    }
    if (url.startsWith(`${AUTHORIZE}?`) && method === 'DELETE') {
      if (opts.authorizeDelete) return json({ error: 'method_not_allowed' }, opts.authorizeDelete)
      return json({ status: 'disconnected', account: new URL(url).searchParams.get('account'), upstream: 'revoked' })
    }
    if (url === CONNECTIONS && method === 'GET') {
      return json({ connections: accounts.map((a) => ({ account: a.account, scopes: a.scope.split(' ') })) })
    }
    if (url.startsWith(`${CONNECTIONS}/`) && method === 'DELETE') {
      return json({ status: 'disconnected', account: decodeURIComponent(url.slice(CONNECTIONS.length + 1)), upstream: 'revoked' })
    }
    if (url === PS_METADATA.auth_token_endpoint) {
      const rt = claims(body!.resource_token as string)
      const presentedToken = body!.presented_token as string | undefined
      if (typeof rt.presented_jti === 'string' && (!presentedToken || claims(presentedToken).jti !== rt.presented_jti)) {
        return json({ error: 'invalid_presented_token' }, 400)
      }
      if (typeof rt.interaction_code === 'string') {
        const code = `PS-${rt.interaction_code}`
        pending.set(code, rt)
        return json({}, 202, { 'aauth-requirement': `requirement=interaction; code="${code}"`, location: `${PS}/pending/${code}` })
      }
      return json({ auth_token: issue(rt, rt.account) })
    }
    if (url.startsWith(`${PS}/pending/`) && personPending.has(url.slice(`${PS}/pending/`.length))) {
      n++
      return json({ person_token: jwt('aa-person+jwt', { jti: `pt${n}`, exp: now() + 3600 }), expires_in: 3600 })
    }
    if (url.startsWith(`${PS}/pending/`)) {
      const rt = pending.get(url.slice(`${PS}/pending/`.length))!
      return json({ auth_token: issue(rt, rt.account ?? opts.picks) })
    }
    if (url.startsWith(`${RES}/v1/`)) {
      const opId = url.slice(`${RES}/v1/`.length)
      const c = presented ? claims(presented) : {}
      if (typeof c.r3_s256 === 'string') {
        return c.r3_s256 === `proposal-${opId}` ? json({ ok: opId, per_call: true }) : json({ error: 'proposal_mismatch' }, 403)
      }
      if (typeof c.account !== 'string') return json({ error: 'account_token_required' }, 401, { 'aauth-requirement': 'requirement=person-token' })
      if (revoked.has(c.jti as string)) return json({ error: 'revoked_jwt' }, 401, { 'aauth-requirement': 'requirement=person-token' })
      if (dead.has(c.jti as string)) {
        n++
        const rt = jwt('aa-resource+jwt', { jti: `rt${n}`, account: c.account, presented_jti: lastPersonJti })
        return json({ error: 'invalid_token' }, 401, { 'aauth-requirement': `requirement=auth-token; resource-token="${rt}"` })
      }
      if (stale.has(c.jti as string)) {
        n++
        const rt = jwt('aa-resource+jwt', { jti: `rt${n}`, account: c.account, presented_jti: c.jti })
        return json({ error: 'reauth_required' }, 401, { 'aauth-requirement': `requirement=auth-token; resource-token="${rt}"` })
      }
      if (opts.irreversible?.includes(opId)) {
        n++
        const rt = jwt('aa-resource+jwt', { jti: `rt${n}`, account: c.account, presented_jti: c.jti, r3_uri: `${RES}/r3/${opId}`, r3_s256: `proposal-${opId}` })
        return json({ error: 'irreversible_step_up' }, 401, { 'aauth-requirement': `requirement=auth-token; resource-token="${rt}"` })
      }
      return json({ ok: opId, account: c.account })
    }
    throw new Error(`unexpected signed fetch: ${method} ${url}`)
  })

  const to = (u: string, method?: string) => calls.filter((c) => c.url === u && (!method || c.method === method))
  return { calls, stale, revoked, dead, to }
}

beforeEach(() => {
  vi.resetAllMocks()
  vi.restoreAllMocks()
})

describe('usesAccountAuthorization', () => {
  it('needs both `connection` and an authorization endpoint', () => {
    expect(usesAccountAuthorization(l1())).toBe(true)
    expect(usesAccountAuthorization(l1({ authorization_endpoint: undefined }))).toBe(false)
    expect(usesAccountAuthorization(l1({ connection: undefined }))).toBe(false)
  })
})

describe('invoke at an account-authorization resource', () => {
  it('authorizes the account once (no r3_operations), holds the token, and presents it on every call', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }] })
    const cfg = config()

    expect(await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })).toEqual({
      kind: 'result',
      status: 200,
      body: { ok: 'listMessages', account: 'a@b.co' },
    })
    const posts = w.to(AUTHORIZE, 'POST')
    expect(posts).toHaveLength(1)
    expect(posts[0]!.body).toEqual({ account: 'a@b.co' })
    expect(w.to(PS_METADATA.auth_token_endpoint)).toHaveLength(1)
    expect(w.to(PS_METADATA.auth_token_endpoint)[0]!.body).toMatchObject({ presented_token: posts[0]!.jwt })

    // A read and an escalation: the same token, no further authorization.
    expect(await invokeAtResource(cfg, l1(), 'getMessage', {}, { account: 'a@b.co' })).toMatchObject({ status: 200 })
    expect(await invokeAtResource(cfg, l1(), 'sendMessage', {}, { account: 'a@b.co' })).toMatchObject({ status: 200 })
    expect(w.to(AUTHORIZE, 'POST')).toHaveLength(1)
    expect(w.to(PS_METADATA.auth_token_endpoint)).toHaveLength(1)

    const api = w.calls.filter((c) => c.url.startsWith(`${RES}/v1/`))
    expect(new Set(api.map((c) => c.jwt)).size).toBe(1)

    const held = (await listTokens(cfg)).filter((t) => t.kind === 'auth')
    expect(held).toHaveLength(1)
    expect(held[0]).toMatchObject({ resource: RES, account: 'a@b.co' })
  })

  it('an opaque resource with exactly one connected account gets it named, and the next call needs no lookup', async () => {
    const w = world({ accounts: [{ account: 'T024', label: 'Acme', scope: 'channels:read' }] })
    const cfg = config()
    const entry = l1({}, true)

    expect(await invokeAtResource(cfg, entry, 'listChannels')).toMatchObject({ status: 200, body: { account: 'T024' } })
    expect(w.to(AUTHORIZE, 'GET')).toHaveLength(1)
    expect(w.to(AUTHORIZE, 'POST')[0]!.body).toEqual({ account: 'T024' })

    expect(await invokeAtResource(cfg, entry, 'listChannels')).toMatchObject({ status: 200 })
    expect(w.to(AUTHORIZE, 'GET')).toHaveLength(1)
    expect(w.to(AUTHORIZE, 'POST')).toHaveLength(1)
  })

  it('with two accounts connected and none named, answers account_required naming them and asks nobody', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: '' }, { account: 'c@d.co', scope: '' }] })
    const out = await invokeAtResource(config(), l1(), 'listMessages')
    expect(out).toEqual({
      kind: 'result',
      status: 400,
      body: { error: 'account_required', accounts: ['a@b.co', 'c@d.co'], detail: 'pass `account` set to one of the listed accounts' },
    })
    expect(w.to(AUTHORIZE, 'POST')).toHaveLength(0)
    expect(w.to(PS_METADATA.auth_token_endpoint)).toHaveLength(0)
  })

  it('a 401 auth-token challenge on the account token goes to the PS, and the retry presents the renewed token', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }] })
    const cfg = config()
    await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })
    const first = (await listTokens(cfg)).find((t) => t.kind === 'auth')!
    w.stale.add(first.jti!)

    expect(await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })).toMatchObject({ status: 200 })
    const exchanges = w.to(PS_METADATA.auth_token_endpoint)
    expect(exchanges).toHaveLength(2)
    // The challenge's resource token goes with the token it named.
    expect(exchanges[1]!.body!.presented_token).toBe(first.value)
    expect(claims(exchanges[1]!.body!.resource_token as string)).not.toHaveProperty('r3_uri')
    // It names the account token presented: that is today's step-up.
    expect(claims(exchanges[1]!.body!.resource_token as string).presented_jti).toBe(first.jti)
    // No new authorization request: the challenge carried the resource token.
    expect(w.to(AUTHORIZE, 'POST')).toHaveLength(1)

    const renewed = (await listTokens(cfg)).find((t) => t.kind === 'auth')!
    expect(renewed.jti).not.toBe(first.jti)
    expect(renewed).toMatchObject({ account: 'a@b.co', presented_jti: first.jti })
    const api = w.calls.filter((c) => c.url.startsWith(`${RES}/v1/`))
    expect(api[api.length - 1]!.jwt).toBe(renewed.value)
  })

  it('an account challenge naming the person token (account token expired or revoked) drops the token and authorizes again from the person token', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }] })
    const cfg = config()
    await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })
    const first = (await listTokens(cfg)).find((t) => t.kind === 'auth')!
    const personJti = claims(w.to(AUTHORIZE, 'POST')[0]!.jwt!).jti
    w.dead.add(first.jti!)

    expect(await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })).toEqual({
      kind: 'result',
      status: 200,
      body: { ok: 'listMessages', account: 'a@b.co' },
    })
    // The challenge's resource token never reaches the PS: it names the person
    // token, and the account token would be refused as presented_token.
    const exchanges = w.to(PS_METADATA.auth_token_endpoint)
    expect(exchanges).toHaveLength(2)
    expect(exchanges.every((e) => claims(e.body!.resource_token as string).presented_jti === personJti)).toBe(true)
    expect(exchanges.map((e) => claims(e.body!.presented_token as string).jti)).toEqual([personJti, personJti])
    // A second POST authorize { account } with the person token instead.
    const posts = w.to(AUTHORIZE, 'POST')
    expect(posts.map((c) => c.body)).toEqual([{ account: 'a@b.co' }, { account: 'a@b.co' }])
    expect(claims(posts[1]!.jwt!).jti).toBe(personJti)

    const held = (await listTokens(cfg)).filter((t) => t.kind === 'auth')
    expect(held).toHaveLength(1)
    expect(held[0]!.jti).not.toBe(first.jti)
    const api = w.calls.filter((c) => c.url.startsWith(`${RES}/v1/`))
    expect(api[api.length - 1]!.jwt).toBe(held[0]!.value)
  })

  it('after authorizing again, an ordinary account challenge on the new token still steps it up', async () => {
    // The re-authorization and the step-up are different challenges: one of
    // each in one call is not a loop.
    const w = world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }], staleIssued: [2] })
    const cfg = config()
    await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })
    w.dead.add((await listTokens(cfg)).find((t) => t.kind === 'auth')!.jti!)

    expect(await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })).toMatchObject({ status: 200 })
    expect(w.to(AUTHORIZE, 'POST')).toHaveLength(2)
    const exchanges = w.to(PS_METADATA.auth_token_endpoint)
    expect(exchanges).toHaveLength(3)
    const second = (await listTokens(cfg)).find((t) => t.kind === 'auth')!
    expect(second.presented_jti).toBe(claims(exchanges[2]!.body!.presented_token as string).jti)
    expect(claims(exchanges[2]!.body!.resource_token as string).presented_jti).toBe(claims(exchanges[2]!.body!.presented_token as string).jti)
  })

  it('an account token the resource refuses (person-token) is dropped and the account authorized again', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }] })
    const cfg = config()
    await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })
    const first = (await listTokens(cfg)).find((t) => t.kind === 'auth')!
    w.revoked.add(first.jti!)

    expect(await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })).toMatchObject({ status: 200 })
    // Never a person token on the API: a second account authorization instead.
    const api = w.calls.filter((c) => c.url.startsWith(`${RES}/v1/`))
    expect(api.every((c) => typeof claims(c.jwt!).account === 'string')).toBe(true)
    expect(w.to(AUTHORIZE, 'POST').map((c) => c.body)).toEqual([{ account: 'a@b.co' }, { account: 'a@b.co' }])
    const held = (await listTokens(cfg)).filter((t) => t.kind === 'auth')
    expect(held).toHaveLength(1)
    expect(held[0]!.jti).not.toBe(first.jti)
  })

  it('a per-call proposal is exchanged and presented once; the account token stays held', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }], irreversible: ['deleteMessage'] })
    const cfg = config()
    await invokeAtResource(cfg, l1(), 'listMessages', {}, { account: 'a@b.co' })
    const account = (await listTokens(cfg)).find((t) => t.kind === 'auth')!

    expect(await invokeAtResource(cfg, l1(), 'deleteMessage', {}, { account: 'a@b.co' })).toEqual({
      kind: 'result',
      status: 200,
      body: { ok: 'deleteMessage', per_call: true },
    })
    const exchanges = w.to(PS_METADATA.auth_token_endpoint)
    expect(exchanges).toHaveLength(2)
    expect(claims(exchanges[1]!.body!.resource_token as string)).toHaveProperty('r3_uri')
    expect(exchanges[1]!.body!.presented_token).toBe(account.value)

    const held = (await listTokens(cfg)).filter((t) => t.kind === 'auth')
    expect(held).toHaveLength(1)
    expect(held[0]!.value).toBe(account.value)

    // The next irreversible call asks again: a proposal is good for one call.
    await invokeAtResource(cfg, l1(), 'deleteMessage', {}, { account: 'a@b.co' })
    expect(w.to(PS_METADATA.auth_token_endpoint)).toHaveLength(3)
  })

  it('an account not connected yet: the PS runs the interaction; the settled token is held for its account', async () => {
    const w = world({ picks: 'T999' })
    const cfg = config()
    const entry = l1({}, true)

    const out = await invokeAtResource(cfg, entry, 'listChannels')
    expect(out).toMatchObject({ kind: 'interaction', interaction: { url: `${PS}/auth` } })
    const post = w.to(AUTHORIZE, 'POST')[0]!
    expect(post.body).toEqual({})

    // The pending settles with the token for the account the person connected
    // at the upstream; the retry presents it and holds it under that account.
    const settled = await (await mockSignedFetch(`${PS}/pending/PS-${claims((w.to(PS_METADATA.auth_token_endpoint)[0]!.body!.resource_token as string)).interaction_code}`, { method: 'GET' })).json()
    expect(await invokeAtResource(cfg, entry, 'listChannels', {}, { authToken: settled.auth_token })).toMatchObject({ status: 200, body: { account: 'T999' } })
    expect((await listTokens(cfg)).filter((t) => t.kind === 'auth').map((t) => t.account)).toEqual(['T999'])

    // Later calls present it without asking anyone.
    expect(await invokeAtResource(cfg, entry, 'listChannels')).toMatchObject({ status: 200 })
    expect(w.to(AUTHORIZE, 'POST')).toHaveLength(1)
  })

  it('a resource that publishes no `connection` keeps the R3 path', async () => {
    const w = world()
    mockSignedFetch.mockImplementation(async (url: string, init: { method?: string; body?: string }) => {
      w.calls.push({ url, method: init.method ?? 'GET', ...(init.body ? { body: JSON.parse(init.body) } : {}) })
      if (url === PS_METADATA.person_token_endpoint) return json({ person_token: 'pt', expires_in: 3600 })
      if (url === AUTHORIZE) return json({ resource_token: 'rt' })
      if (url === PS_METADATA.auth_token_endpoint) return json({ auth_token: 'at' })
      return json({ ok: true })
    })
    await invokeAtResource(config(), l1({ connection: undefined, account_description: undefined, access_mode: 'auth-token' }), 'listMessages', {}, { account: 'a@b.co' })
    expect(w.to(AUTHORIZE, 'POST')[0]!.body).toEqual({ account: 'a@b.co', r3_operations: { vocabulary: VOCAB, operations: [{ operationId: 'listMessages' }] } })
    expect(w.to(AUTHORIZE, 'GET')).toHaveLength(0)
  })
})

describe('connectAtResource at an account-authorization resource', () => {
  it('POSTs the authorization endpoint with account and scope, and surfaces the PS interaction', async () => {
    const w = world()
    const out = await connectAtResource(config(), l1(), { account: 'a@b.co', scopes: ['gmail.readonly', 'gmail.send'] })
    expect(out).toMatchObject({ kind: 'interaction', interaction: { url: `${PS}/auth` } })
    expect(w.to(AUTHORIZE, 'POST')[0]!.body).toEqual({ account: 'a@b.co', scope: 'gmail.readonly gmail.send' })
    expect(w.to(CONNECTIONS)).toHaveLength(0)
  })

  it('an account connected with its scopes and authorized at the PS answers ready and keeps the token; a repeat asks nobody', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }] })
    const cfg = config()
    expect(await connectAtResource(cfg, l1(), { account: 'a@b.co' })).toEqual({ kind: 'ready', reason: 'already_connected', account: 'a@b.co' })
    expect((await listTokens(cfg)).filter((t) => t.kind === 'auth').map((t) => t.account)).toEqual(['a@b.co'])

    const before = w.calls.length
    expect(await connectAtResource(cfg, l1(), { account: 'a@b.co' })).toMatchObject({ kind: 'ready', reason: 'already_connected' })
    expect(w.calls.slice(before).map((c) => c.url)).toEqual([])
  })

  it('a held token does not skip a connect that asks for a scope the account lacks', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }] })
    const cfg = config()
    await connectAtResource(cfg, l1(), { account: 'a@b.co' })
    const out = await connectAtResource(cfg, l1(), { account: 'a@b.co', scopes: ['gmail.send'] })
    expect(out).toMatchObject({ kind: 'interaction' })
    expect(w.to(AUTHORIZE, 'POST').map((c) => c.body)).toEqual([{ account: 'a@b.co' }, { account: 'a@b.co', scope: 'gmail.send' }])
  })

  it('names the one connected account at an opaque resource', async () => {
    const w = world({ accounts: [{ account: 'T024', scope: '' }] })
    expect(await connectAtResource(config(), l1({}, true))).toEqual({ kind: 'ready', reason: 'already_connected', account: 'T024' })
    expect(w.to(AUTHORIZE, 'POST')[0]!.body).toEqual({ account: 'T024' })
  })

  it('surfaces the resource\'s account_required refusal as an error the tool can read', async () => {
    world({ authorizeError: { status: 400, body: { error: 'account_required', account_description: 'Google account email address' } } })
    expect(await connectAtResource(config(), l1())).toEqual({
      kind: 'error',
      status: 400,
      body: { error: 'account_required', account_description: 'Google account email address' },
    })
  })
})

describe('list and delete at an account-authorization resource', () => {
  it('lists accounts from GET authorization_endpoint', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', label: 'Dick', scope: 'gmail.readonly gmail.send' }] })
    expect(await listConnections(config(), l1())).toEqual({
      kind: 'rows',
      rows: [{ account: 'a@b.co', account_label: 'Dick', scopes: ['gmail.readonly', 'gmail.send'] }],
    })
    expect(w.to(CONNECTIONS)).toHaveLength(0)
  })

  it('falls back to GET /connections when the authorization endpoint answers 404', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }], authorizeGet: 404 })
    expect(await listConnections(config(), l1())).toEqual({ kind: 'rows', rows: [{ account: 'a@b.co', scopes: ['gmail.readonly'] }] })
    expect(w.to(AUTHORIZE, 'GET')).toHaveLength(1)
    expect(w.to(CONNECTIONS, 'GET')).toHaveLength(1)
  })

  it('deletes each account with DELETE authorization_endpoint?account=', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: '' }, { account: 'c@d.co', scope: '' }] })
    expect(await disconnectAll(config(), l1())).toEqual([
      { account: 'a@b.co', status: 200, upstream: 'revoked' },
      { account: 'c@d.co', status: 200, upstream: 'revoked' },
    ])
    expect(w.calls.filter((c) => c.method === 'DELETE').map((c) => c.url)).toEqual([`${AUTHORIZE}?account=a%40b.co`, `${AUTHORIZE}?account=c%40d.co`])
  })

  it('falls back to DELETE /connections/:account on 405, and stays there', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: '' }, { account: 'c@d.co', scope: '' }], authorizeDelete: 405 })
    expect(await disconnectAll(config(), l1())).toEqual([
      { account: 'a@b.co', status: 200, upstream: 'revoked' },
      { account: 'c@d.co', status: 200, upstream: 'revoked' },
    ])
    expect(w.calls.filter((c) => c.method === 'DELETE').map((c) => c.url)).toEqual([
      `${AUTHORIZE}?account=a%40b.co`,
      `${CONNECTIONS}/a%40b.co`,
      `${CONNECTIONS}/c%40d.co`,
    ])
  })

  it('a listing that came from /connections deletes through /connections', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', scope: '' }], authorizeGet: 405 })
    await disconnectAll(config(), l1())
    expect(w.calls.filter((c) => c.method === 'DELETE').map((c) => c.url)).toEqual([`${CONNECTIONS}/a%40b.co`])
  })
})

// ── Through the MCP tools ──

function memoryL1(entries: L1Entry[]): L1Store {
  const map = new Map(entries.map((e) => [e.resource, e]))
  return {
    list: async () => [...map.values()],
    get: async (host) => map.get(host),
    upsert: async (e) => void map.set(e.resource, e),
    remove: async (host) => map.delete(host),
    touch: async () => {},
  }
}

async function toolsClient(l1Store: L1Store) {
  const server = new McpServer({ name: 'test', version: '0.0.0' })
  const cfg = config()
  await buildProxyTools(server, {
    l1: l1Store,
    registryCache: { read: async () => undefined, write: async () => {} },
    identity: { resolve: async () => ({ kind: 'ready', cfg }), peek: () => cfg },
    connectBudgetMs: 30,
  })
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
  const client = new Client({ name: 'test-client', version: '0.0.0' })
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)])
  return { client, cfg, close: async () => void (await client.close()) }
}

const textOf = (result: unknown): string =>
  ((result as { content: { type: string; text?: string }[] }).content ?? []).map((c) => c.text ?? '').join('\n')
const summaryOf = (result: unknown) => {
  const body = textOf(result)
  return JSON.parse(body.includes('\n\n') ? body.slice(0, body.indexOf('\n\n')) : body) as { results: Array<Record<string, unknown>> }
}

describe('the tools at an account-authorization resource', () => {
  it('connect_resources: POST authorize with scope, the URL, then connected with the token kept — and invoke presents it', async () => {
    const w = world({ accounts: [] })
    const store = memoryL1([l1()])
    const { client, cfg, close } = await toolsClient(store)
    try {
      const args = { items: [{ resource: 'res.example', account: 'a@b.co', scopes: ['gmail.readonly'] }] }
      const first = await client.callTool({ name: 'connect_resources', arguments: args })
      expect(textOf(first)).toContain(`${PS}/auth?code=PS-`)
      expect(summaryOf(first).results[0]).toMatchObject({ outcome: 'still_pending' })
      expect(w.to(AUTHORIZE, 'POST')[0]!.body).toEqual({ account: 'a@b.co', scope: 'gmail.readonly' })
      expect(w.to(CONNECTIONS)).toHaveLength(0)

      // The person finishes; the repeat call polls the pending, which settles
      // with the auth token.
      const second = summaryOf(await client.callTool({ name: 'connect_resources', arguments: args }))
      expect(second.results[0]).toMatchObject({ outcome: 'connected', account: 'a@b.co' })
      const held = (await listTokens(cfg)).filter((t) => t.kind === 'auth')
      expect(held.map((t) => t.account)).toEqual(['a@b.co'])

      const invoked = JSON.parse(textOf(await client.callTool({ name: 'invoke', arguments: { resource: 'res.example', op_id: 'listMessages', account: 'a@b.co' } })))
      expect(invoked).toMatchObject({ status: 200, body: { account: 'a@b.co' } })
      expect(w.to(AUTHORIZE, 'POST')).toHaveLength(1)
      expect(w.calls.filter((c) => c.url.startsWith(`${RES}/v1/`))[0]!.jwt).toBe(held[0]!.value)
    } finally {
      await close()
    }
  })

  it('connect_resources: a first connect waits on the PS for the person token, then goes on to POST authorize and hands over the account URL', async () => {
    const w = world({ accounts: [], personInteraction: true })
    const { client, cfg, close } = await toolsClient(memoryL1([l1()]))
    try {
      const args = { items: [{ resource: 'res.example', account: 'a@b.co' }] }
      const first = await client.callTool({ name: 'connect_resources', arguments: args })
      expect(textOf(first)).toContain(`${PS}/auth?code=PS-PT`)
      expect(summaryOf(first).results[0]).toMatchObject({ outcome: 'still_pending' })
      expect(w.to(AUTHORIZE, 'POST')).toHaveLength(0)

      // The person approves the person token. The repeat call keeps it and
      // asks the resource for the account: a second URL, not `connected`.
      const second = await client.callTool({ name: 'connect_resources', arguments: args })
      expect(w.to(AUTHORIZE, 'POST')).toHaveLength(1)
      expect(w.to(AUTHORIZE, 'POST')[0]!.body).toEqual({ account: 'a@b.co' })
      expect(textOf(second)).toContain(`${PS}/auth?code=PS-IC`)
      expect(summaryOf(second).results[0]).toMatchObject({ outcome: 'still_pending' })
      expect((await listTokens(cfg)).filter((t) => t.kind === 'person')).toHaveLength(1)

      // The person finishes the account; the auth token is held for it.
      const third = summaryOf(await client.callTool({ name: 'connect_resources', arguments: args }))
      expect(third.results[0]).toMatchObject({ outcome: 'connected', account: 'a@b.co' })
      expect((await listTokens(cfg)).filter((t) => t.kind === 'auth').map((t) => t.account)).toEqual(['a@b.co'])
      expect(w.to(PS_METADATA.person_token_endpoint)).toHaveLength(1)
    } finally {
      await close()
    }
  })

  it('connect_resources: an account the resource already connected, and the agent already authorized, answers ready', async () => {
    world({ accounts: [{ account: 'a@b.co', scope: 'gmail.readonly' }] })
    const { client, close } = await toolsClient(memoryL1([l1()]))
    try {
      const out = summaryOf(await client.callTool({ name: 'connect_resources', arguments: { items: [{ resource: 'res.example', account: 'a@b.co' }] } }))
      expect(out.results[0]).toMatchObject({ outcome: 'ready', reason: 'already_connected', account: 'a@b.co' })
    } finally {
      await close()
    }
  })

  it('connect_resources: the top-level account_description alone makes an item without account account_required', async () => {
    const w = world()
    const entry = l1({ connection: { endpoint: CONNECTIONS, upstream_name: 'Google' } })
    const { client, close } = await toolsClient(memoryL1([entry]))
    try {
      const out = summaryOf(await client.callTool({ name: 'connect_resources', arguments: { items: [{ resource: 'res.example' }] } }))
      expect(out.results[0]).toMatchObject({ outcome: 'account_required', account_description: 'Google account email address' })
      expect(w.to(AUTHORIZE)).toHaveLength(0)
    } finally {
      await close()
    }
  })

  it('connect_resources: the resource\'s account_required refusal answers account_required', async () => {
    world({ authorizeError: { status: 400, body: { error: 'account_required', account_description: 'Slack workspace' } } })
    const { client, close } = await toolsClient(memoryL1([l1({}, true)]))
    try {
      const out = summaryOf(await client.callTool({ name: 'connect_resources', arguments: { items: [{ resource: 'res.example' }] } }))
      expect(out.results[0]).toMatchObject({ outcome: 'account_required', account_description: 'Slack workspace' })
    } finally {
      await close()
    }
  })

  it('list_resources reads accounts from GET authorize; delete_resource deletes through it', async () => {
    const w = world({ accounts: [{ account: 'a@b.co', label: 'Dick', scope: 'gmail.readonly' }] })
    const store = memoryL1([l1()])
    const { client, close } = await toolsClient(store)
    try {
      const listed = JSON.parse(textOf(await client.callTool({ name: 'list_resources', arguments: {} })))
      expect(listed[0]).toMatchObject({
        resource: 'res.example',
        connection: { upstream_name: 'Google', account_description: 'Google account email address' },
        connections: [{ account: 'a@b.co', account_label: 'Dick', scopes: ['gmail.readonly'] }],
      })
      expect(w.to(AUTHORIZE, 'GET')).toHaveLength(1)
      expect(w.to(CONNECTIONS)).toHaveLength(0)

      const deleted = JSON.parse(textOf(await client.callTool({ name: 'delete_resource', arguments: { resource: 'res.example' } })))
      expect(deleted).toEqual({ deleted: 'res.example', disconnected: [{ account: 'a@b.co', status: 200, upstream: 'revoked' }] })
      expect(w.calls.filter((c) => c.method === 'DELETE').map((c) => c.url)).toEqual([`${AUTHORIZE}?account=a%40b.co`])
      expect(await store.get('res.example')).toBeUndefined()
    } finally {
      await close()
    }
  })
})
