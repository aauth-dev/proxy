// The agent's tokens — the store, its records and the lifetime rules moved to
// @aauth/agent (aauth-dev/proxy#40) and are re-exported here. The
// filesystem-backed store is a Node host adapter and stays in this package.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { createLeaseTable, tokenKeyOf, tokenKeyString } from '@aauth/agent'
import type { TokenKey, TokenRecord, TokenStore } from '@aauth/agent'

export {
  ACTIVE_WITHIN_SECS,
  authTokenRecord,
  createLeaseTable,
  createMemoryTokenStore,
  EXPIRY_SKEW_SECS,
  grantsAtLeast,
  grantsOperation,
  isDueForRefresh,
  isLive,
  jtiOf,
  LEASE_MS,
  LEASE_WAIT_MS,
  NO_LEASE,
  operationName,
  REFRESH_MARGIN_SECS,
  sameOperation,
  tokenKeyOf,
  tokenKeyString,
  uniqueOperations,
  wasInUse,
} from '@aauth/agent'
export type { OperationSet, TokenBudget, TokenKey, TokenKind, TokenRecord, TokenStore } from '@aauth/agent'

interface TokenFile {
  tokens: TokenRecord[]
}

/** Filesystem-backed token store at ~/.aauth/proxy/tokens.json (mode 0600). */
export function createFsTokenStore(opts: { dir?: string } = {}): TokenStore {
  const stateDir = opts.dir ?? join(homedir(), '.aauth', 'proxy')
  const path = join(stateDir, 'tokens.json')
  const leases = createLeaseTable()

  function load(): TokenFile {
    if (!existsSync(path)) return { tokens: [] }
    try {
      return JSON.parse(readFileSync(path, 'utf8')) as TokenFile
    } catch {
      return { tokens: [] }
    }
  }

  function save(file: TokenFile): void {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, JSON.stringify(file, null, 2), { mode: 0o600 })
  }

  const find = (file: TokenFile, key: TokenKey) => {
    const k = tokenKeyString(key)
    return file.tokens.findIndex((t) => tokenKeyString(t) === k)
  }

  return {
    async get(key) {
      const file = load()
      const i = find(file, key)
      return i < 0 ? undefined : file.tokens[i]
    },
    async put(record) {
      const file = load()
      const i = find(file, record)
      if (i < 0) file.tokens.push(record)
      else file.tokens[i] = record
      save(file)
    },
    async update(key, jti, patch) {
      const file = load()
      const i = find(file, key)
      const cur = i < 0 ? undefined : file.tokens[i]
      if (!cur || cur.jti !== jti) return
      file.tokens[i] = { ...cur, ...patch, ...tokenKeyOf(cur) }
      save(file)
    },
    async drop(key, jti) {
      const file = load()
      const i = find(file, key)
      const cur = i < 0 ? undefined : file.tokens[i]
      if (!cur || (jti !== undefined && cur.jti !== jti)) return
      file.tokens.splice(i, 1)
      save(file)
    },
    async list() {
      return load().tokens
    },
    async flush() {
      save({ tokens: [] })
    },
    acquire: (key) => leases.acquire(tokenKeyString(key)),
    release: (key, lease) => leases.release(tokenKeyString(key), lease),
  }
}
