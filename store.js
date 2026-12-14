/**
 * Durable host list for the SSH servers bundle.
 *
 * Everything the panel owns lives in one credential record owned by this
 * plugin (scope `ssh-servers`): the user-created groups, every host with its
 * address, user, password or private key, and the optional jump server that
 * must be crossed to reach it. The credential store is the only persistence:
 * nothing is written to the profile's `cordis.patch.yml`, and the record
 * payload is opaque to the harness.
 *
 * Three projections leave this module: {@link publicView} for the panel (the
 * configuration the user typed, whether a secret exists, never the secret),
 * {@link agentView} for a model (id, label, group, jump label, note — no
 * address, no user, no secret), and the raw host used only to open a
 * connection.
 */

import { randomBytes } from 'node:crypto'
import { RECORD_KEY } from './shared.js'
import { looksLikePublicKey, parsePublicKey, validatePrivateKey } from './ssh.js'
import { resolveRoute } from './route.js'

/** Credential record version written by this plugin. */
const RECORD_VERSION = 2

/** Refuse absurd lists rather than growing one record without bound. */
const MAX_HOSTS = 100

/** Groups are a browsing aid; this ceiling keeps the strip usable. */
const MAX_GROUPS = 40

/** Longest accepted group name. */
const MAX_GROUP_NAME = 60

/** Longest accepted public key line (a comment may be long, but not endless). */
const MAX_PUBLIC_KEY_LENGTH = 8192

/** Authentication choices a host may carry.
 *
 * `agent` and `system` are the same promise to the user — "use the keys that
 * are already on this computer" — and differ only in how they are honoured:
 * `system` runs the local `ssh` program, `agent` lets ssh2 read the local key
 * files. `agent` is kept as the stored value of hosts saved before `system`
 * existed, so an old host keeps working without being re-created.
 */
export const AUTH_METHODS = ['password', 'key', 'agent', 'system']

/** Modes that authenticate with keys already present on this machine. */
export const LOCAL_KEY_METHODS = ['agent', 'system']

/**
 * Build one failure result.
 * @param code - stable machine code.
 * @param message - English explanation, shown when the panel has no copy.
 * @returns the failure.
 */
function failure(code, message) {
  return { ok: false, code, message }
}

/**
 * Wrap a persisted state as a successful result.
 * @param state - groups and hosts after the write.
 * @returns the result.
 */
function success(state) {
  return { ok: true, state }
}

/**
 * Normalize whatever the credential record holds into groups and hosts.
 * A record written by another version, or hand-edited JSON, must not crash
 * the plugin: unknown shapes degrade to an empty state.
 * @param record - stored record, if any.
 * @returns the normalized state.
 */
export function readState(record) {
  const empty = { groups: [], hosts: [] }
  if (record === undefined || record === null || typeof record !== 'object') return empty
  if (record.kind !== 'grant') return empty
  const payload = record.payload
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) return empty
  const groups = []
  const names = new Set()
  if (Array.isArray(payload.groups)) {
    for (const entry of payload.groups.slice(0, MAX_GROUPS)) {
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) continue
      const id = typeof entry.id === 'string' ? entry.id.trim() : ''
      const name = typeof entry.name === 'string' ? entry.name.trim().slice(0, MAX_GROUP_NAME) : ''
      if (id === '' || name === '' || names.has(name.toLowerCase())) continue
      names.add(name.toLowerCase())
      groups.push({ id, name })
    }
  }
  const hosts = []
  if (Array.isArray(payload.hosts)) {
    for (const entry of payload.hosts.slice(0, MAX_HOSTS)) {
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) continue
      const host = normalizeStoredHost(entry, groups)
      if (host !== undefined) hosts.push(host)
    }
  }
  // A reference to a host that is not stored can never open; dropping it keeps
  // the panel's jump select and the saved state in agreement.
  const known = new Set(hosts.map(host => host.id))
  for (const host of hosts) {
    if (host.jumpHostId !== undefined && !known.has(host.jumpHostId)) delete host.jumpHostId
  }
  return { groups, hosts }
}

/**
 * Coerce one stored host into the exact shape this module reads back.
 * @param entry - raw stored object.
 * @param groups - groups that exist, for reference cleanup.
 * @returns normalized host, or undefined when the entry is unusable.
 */
function normalizeStoredHost(entry, groups) {
  const id = typeof entry.id === 'string' ? entry.id.trim() : ''
  const address = typeof entry.host === 'string' ? entry.host.trim() : ''
  if (id === '' || address === '') return undefined
  const port = Number(entry.port)
  const auth = AUTH_METHODS.includes(entry.auth) ? entry.auth : 'password'
  const groupId = typeof entry.groupId === 'string' && groups.some(group => group.id === entry.groupId)
    ? entry.groupId
    : ''
  return {
    id,
    label: typeof entry.label === 'string' && entry.label.trim() !== '' ? entry.label.trim() : address,
    host: address,
    port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 22,
    username: typeof entry.username === 'string' ? entry.username.trim() : '',
    auth,
    ...groupId === '' ? {} : { groupId },
    ...typeof entry.jumpHostId === 'string' && entry.jumpHostId !== '' && entry.jumpHostId !== id
      ? { jumpHostId: entry.jumpHostId }
      : {},
    ...typeof entry.password === 'string' && entry.password !== '' ? { password: entry.password } : {},
    ...typeof entry.privateKey === 'string' && entry.privateKey !== '' ? { privateKey: entry.privateKey } : {},
    ...typeof entry.passphrase === 'string' && entry.passphrase !== '' ? { passphrase: entry.passphrase } : {},
    ...typeof entry.publicKey === 'string' && entry.publicKey !== '' ? { publicKey: entry.publicKey } : {},
    ...typeof entry.publicKeyType === 'string' && entry.publicKeyType !== '' ? { publicKeyType: entry.publicKeyType } : {},
    ...typeof entry.publicKeyFingerprint === 'string' && entry.publicKeyFingerprint !== ''
      ? { publicKeyFingerprint: entry.publicKeyFingerprint }
      : {},
    ...typeof entry.publicKeyInstalledAt === 'string' && entry.publicKeyInstalledAt !== ''
      ? { publicKeyInstalledAt: entry.publicKeyInstalledAt }
      : {},
    ...typeof entry.fingerprint === 'string' && entry.fingerprint !== '' ? { fingerprint: entry.fingerprint } : {},
    ...typeof entry.note === 'string' && entry.note.trim() !== '' ? { note: entry.note.trim() } : {},
    createdAt: typeof entry.createdAt === 'string' ? entry.createdAt : new Date(0).toISOString(),
    updatedAt: typeof entry.updatedAt === 'string' ? entry.updatedAt : new Date(0).toISOString(),
    ...entry.lastTest !== null && typeof entry.lastTest === 'object' && !Array.isArray(entry.lastTest)
      ? { lastTest: normalizeLastTest(entry.lastTest) }
      : {},
  }
}

/**
 * Normalize one stored test outcome.
 * @param value - raw stored outcome.
 * @returns the outcome the panel renders.
 */
function normalizeLastTest(value) {
  return {
    at: typeof value.at === 'string' ? value.at : new Date(0).toISOString(),
    ok: value.ok === true,
    message: typeof value.message === 'string' ? value.message : '',
    latencyMs: Number.isFinite(value.latencyMs) ? Number(value.latencyMs) : 0,
  }
}

/**
 * Index one state for view projection.
 * @param state - groups and hosts.
 * @returns lookups by id.
 */
export function indexState(state) {
  return {
    groups: new Map(state.groups.map(group => [group.id, group])),
    hosts: new Map(state.hosts.map(host => [host.id, host])),
  }
}

/**
 * The projection the user's panel receives.
 * @param host - stored host.
 * @param index - lookups from {@link indexState}.
 * @returns a JSON-safe view without any secret material.
 */
export function publicView(host, index) {
  const group = host.groupId === undefined ? undefined : index.groups.get(host.groupId)
  const jump = host.jumpHostId === undefined ? undefined : index.hosts.get(host.jumpHostId)
  return {
    id: host.id,
    label: host.label,
    host: host.host,
    port: host.port,
    username: host.username,
    auth: host.auth,
    note: host.note ?? '',
    groupId: group?.id ?? '',
    group: group?.name ?? '',
    jumpHostId: jump?.id ?? '',
    jumpLabel: jump?.label ?? '',
    hasPassword: typeof host.password === 'string' && host.password !== '',
    hasPrivateKey: typeof host.privateKey === 'string' && host.privateKey !== '',
    hasPassphrase: typeof host.passphrase === 'string' && host.passphrase !== '',
    publicKey: host.publicKey ?? '',
    publicKeyType: host.publicKeyType ?? '',
    publicKeyFingerprint: host.publicKeyFingerprint ?? '',
    publicKeyInstalledAt: host.publicKeyInstalledAt ?? '',
    hasPublicKey: typeof host.publicKey === 'string' && host.publicKey !== '',
    fingerprint: host.fingerprint ?? '',
    createdAt: host.createdAt,
    updatedAt: host.updatedAt,
    lastTest: host.lastTest ?? null,
  }
}

/**
 * The projection a model receives: enough to name a server and its place,
 * nothing that identifies or authenticates it.
 * @param host - stored host.
 * @param index - lookups from {@link indexState}.
 * @returns id, label, group name, jump label, and an optional note.
 */
export function agentView(host, index) {
  const group = host.groupId === undefined ? undefined : index.groups.get(host.groupId)
  const jump = host.jumpHostId === undefined ? undefined : index.hosts.get(host.jumpHostId)
  return {
    id: host.id,
    label: host.label,
    group: group?.name ?? '',
    via: jump?.label ?? '',
    note: host.note ?? '',
  }
}

/**
 * Validate one group name against the stored groups.
 * @param name - candidate name.
 * @param groups - existing groups.
 * @param exceptId - group being renamed, excluded from the uniqueness check.
 * @returns `{ name }` normalized, or a failure.
 */
function groupName(name, groups, exceptId) {
  const clean = typeof name === 'string' ? name.trim() : ''
  if (clean === '') return failure('group-name-required', 'A group name is required.')
  if (clean.length > MAX_GROUP_NAME) {
    return failure('group-name-too-long', `A group name must be at most ${MAX_GROUP_NAME} characters.`)
  }
  const lowered = clean.toLowerCase()
  const clash = groups.find(group => group.id !== exceptId && group.name.toLowerCase() === lowered)
  if (clash !== undefined) return failure('group-duplicate', `A group named "${clean}" already exists.`)
  return { ok: true, name: clean }
}

/**
 * Validate and merge a panel submission into a stored host.
 * Secrets are write-only: an absent field keeps the stored value, while an
 * empty string clears it. A stale secret of another authentication method is
 * dropped so a changed method never leaves an unusable credential behind.
 * @param input - host object from the panel.
 * @param existing - the host being updated, or undefined when creating.
 * @param state - current groups and hosts.
 * @returns `{ host }` on success or a failure result.
 */
export function mergeHost(input, existing, state) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    return failure('invalid-input', 'The host payload must be an object.')
  }
  const now = new Date().toISOString()
  const address = typeof input.host === 'string' ? input.host.trim() : ''
  if (address === '' || /\s/.test(address)) {
    return failure('invalid-input', 'The host address is required and must not contain spaces.')
  }
  const username = typeof input.username === 'string' ? input.username.trim() : ''
  if (username === '') return failure('invalid-input', 'The user name is required.')
  const port = Number(input.port === undefined || input.port === '' ? 22 : input.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return failure('invalid-input', 'The port must be an integer between 1 and 65535.')
  }
  const auth = AUTH_METHODS.includes(input.auth) ? input.auth : 'password'
  const label = (typeof input.label === 'string' ? input.label : '').trim() || address
  if (label.length > 120) return failure('invalid-input', 'The name must be at most 120 characters.')
  const note = (typeof input.note === 'string' ? input.note : '').trim()
  if (note.length > 500) return failure('invalid-input', 'The note must be at most 500 characters.')

  // The public key is optional and independent of the authentication method:
  // it is what the server stores in authorized_keys, never a credential.
  const publicKeyInput = typeof input.publicKey === 'string' ? input.publicKey.trim() : undefined
  let publicKeyChange
  if (publicKeyInput !== undefined) {
    if (publicKeyInput === '') {
      publicKeyChange = { clear: true }
    } else {
      if (publicKeyInput.length > MAX_PUBLIC_KEY_LENGTH) {
        return failure('public-key-too-long', `A public key must be at most ${MAX_PUBLIC_KEY_LENGTH} characters.`)
      }
      const parsed = parsePublicKey(publicKeyInput)
      if (parsed.error !== undefined) {
        return failure(parsed.error, parsed.error === 'public-key-is-private'
          ? 'This is a private key. Paste the matching public key (ssh-ed25519 AAAA...).'
          : 'The public key could not be read. Expected a line like "ssh-ed25519 AAAA... comment".')
      }
      publicKeyChange = { parsed }
    }
  }
  const id = existing !== undefined ? existing.id : `h${randomBytes(5).toString('hex')}`
  if (existing === undefined && state.hosts.length >= MAX_HOSTS) {
    return failure('too-many-hosts', `At most ${MAX_HOSTS} servers can be stored.`)
  }
  const clash = state.hosts.find(entry => entry.id !== id && entry.label.toLowerCase() === label.toLowerCase())
  if (clash !== undefined) {
    return failure('duplicate-label', `Another server already uses the name "${label}".`)
  }

  const groupId = typeof input.groupId === 'string' && input.groupId !== '' ? input.groupId : ''
  if (groupId !== '' && !state.groups.some(group => group.id === groupId)) {
    return failure('unknown-group', 'That group no longer exists.')
  }
  const jumpHostId = typeof input.jumpHostId === 'string' && input.jumpHostId !== '' ? input.jumpHostId : ''
  if (jumpHostId === id) return failure('jump-self', 'A server cannot be its own jump server.')
  if (jumpHostId !== '' && !state.hosts.some(entry => entry.id === jumpHostId)) {
    return failure('jump-missing', 'The jump server no longer exists.')
  }

  const next = {
    id,
    label,
    host: address,
    port,
    username,
    auth,
    ...groupId === '' ? {} : { groupId },
    ...jumpHostId === '' ? {} : { jumpHostId },
    ...existing?.password !== undefined ? { password: existing.password } : {},
    ...existing?.privateKey !== undefined ? { privateKey: existing.privateKey } : {},
    ...existing?.passphrase !== undefined ? { passphrase: existing.passphrase } : {},
    ...existing?.publicKey !== undefined ? { publicKey: existing.publicKey } : {},
    ...existing?.publicKeyType !== undefined ? { publicKeyType: existing.publicKeyType } : {},
    ...existing?.publicKeyFingerprint !== undefined ? { publicKeyFingerprint: existing.publicKeyFingerprint } : {},
    ...existing?.publicKeyInstalledAt !== undefined ? { publicKeyInstalledAt: existing.publicKeyInstalledAt } : {},
    ...existing?.fingerprint !== undefined ? { fingerprint: existing.fingerprint } : {},
    ...existing?.note !== undefined ? { note: existing.note } : {},
    ...existing?.lastTest !== undefined ? { lastTest: existing.lastTest } : {},
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  }

  if (auth === 'password') {
    delete next.privateKey
    delete next.passphrase
    if (typeof input.password === 'string') {
      if (input.password === '') delete next.password
      else next.password = input.password
    }
    if (next.password === undefined) {
      return failure('password-required', 'A password is required for password authentication.')
    }
  } else if (auth === 'key') {
    delete next.password
    if (typeof input.privateKey === 'string') {
      const text = input.privateKey.trim()
      if (text === '') {
        delete next.privateKey
        delete next.passphrase
      } else {
        next.privateKey = text
      }
    }
    if (typeof input.passphrase === 'string') {
      if (input.passphrase === '') delete next.passphrase
      else next.passphrase = input.passphrase
    }
    if (next.privateKey === undefined) {
      return failure('key-required', 'A private key is required for key authentication.')
    }
    // A pasted public key cannot authenticate; say so instead of reporting a
    // generic parse failure.
    if (looksLikePublicKey(next.privateKey)) {
      return failure('key-is-public',
        'This is a public key. Authentication needs the private key; the public key belongs in its own field.')
    }
    const keyProblem = validatePrivateKey(next.privateKey, next.passphrase)
    if (keyProblem !== undefined) {
      return failure('key-invalid', `The private key could not be read: ${keyProblem}`)
    }
  } else {
    delete next.password
    delete next.privateKey
    delete next.passphrase
  }

  if (publicKeyChange !== undefined) {
    if (publicKeyChange.clear === true) {
      delete next.publicKey
      delete next.publicKeyType
      delete next.publicKeyFingerprint
      delete next.publicKeyInstalledAt
    } else {
      const parsed = publicKeyChange.parsed
      next.publicKey = parsed.key
      next.publicKeyType = parsed.type
      next.publicKeyFingerprint = parsed.fingerprint
      // A different key invalidates the record of an earlier install.
      if (existing?.publicKeyFingerprint !== parsed.fingerprint) delete next.publicKeyInstalledAt
    }
  }
  if (jumpHostId !== '') {
    const probe = [...state.hosts.filter(entry => entry.id !== id), next]
    const routed = resolveRoute(next, probe)
    if (routed.ok !== true) return failure(routed.code, routed.message)
  }
  // A new address, user, or method invalidates an earlier host-key pin.
  if (existing !== undefined
    && (existing.host !== next.host || existing.port !== next.port || existing.auth !== next.auth)) {
    delete next.fingerprint
  }
  return { ok: true, host: next }
}

/**
 * Credential-record backed host store.
 * @param ctx - plugin context providing the optional `credentials` service.
 * @returns the operations the plugin uses.
 */
export function createStore(ctx) {
  /**
   * Resolve the credential provider, or explain why nothing can be stored.
   * @returns the provider.
   */
  function provider() {
    const credentials = ctx.get('credentials')
    if (credentials === undefined) {
      throw new Error('The credential store is not available in this profile, so hosts cannot be saved.')
    }
    return credentials
  }

  /**
   * Read the persisted state.
   * @returns groups and hosts.
   */
  async function load() {
    const record = await provider().readRecord(RECORD_KEY)
    return readState(record)
  }

  /**
   * Replace the persisted state.
   * @param state - complete state to write.
   */
  async function write(state) {
    try {
      await provider().modifyRecord(RECORD_KEY, async () => ({
        kind: 'grant',
        payload: {
          version: RECORD_VERSION,
          groups: state.groups,
          hosts: state.hosts,
        },
      }))
    } catch (error) {
      throw new Error(`Could not save the server list: ${error instanceof Error ? error.message : String(error)}`)
    }
  }

  /**
   * Create or update one host.
   * @param input - submitted host object.
   * @returns the new state, or a failure result.
   */
  async function save(input) {
    const state = await load()
    const existing = typeof input?.id === 'string' && input.id !== ''
      ? state.hosts.find(entry => entry.id === input.id)
      : undefined
    if (typeof input?.id === 'string' && input.id !== '' && existing === undefined) {
      return failure('unknown-host', 'That server no longer exists.')
    }
    const merged = mergeHost(input, existing, state)
    if (merged.ok !== true) return merged
    const hosts = existing === undefined
      ? [...state.hosts, merged.host]
      : state.hosts.map(entry => (entry.id === merged.host.id ? merged.host : entry))
    const next = { groups: state.groups, hosts }
    try {
      await write(next)
    } catch (error) {
      return failure('write-failed', error instanceof Error ? error.message : String(error))
    }
    return success(next)
  }

  /**
   * Remove one host, and clear it from any host that jumped through it.
   * @param id - host id.
   * @returns the new state, or a failure result.
   */
  async function remove(id) {
    const state = await load()
    if (!state.hosts.some(entry => entry.id === id)) {
      return failure('unknown-host', 'That server no longer exists.')
    }
    const hosts = state.hosts
      .filter(entry => entry.id !== id)
      .map((entry) => {
        if (entry.jumpHostId !== id) return entry
        const next = { ...entry }
        delete next.jumpHostId
        return next
      })
    const next = { groups: state.groups, hosts }
    try {
      await write(next)
    } catch (error) {
      return failure('write-failed', error instanceof Error ? error.message : String(error))
    }
    return success(next)
  }

  /**
   * Store the outcome of a connection test, and optionally pin the host key.
   * @param id - host id.
   * @param outcome - measured result.
   * @returns the new state, or undefined when the host vanished.
   */
  async function recordTest(id, outcome) {
    const state = await load()
    const current = state.hosts.find(entry => entry.id === id)
    if (current === undefined) return undefined
    const updated = {
      ...current,
      lastTest: {
        at: new Date().toISOString(),
        ok: outcome.ok === true,
        message: outcome.message,
        latencyMs: outcome.latencyMs,
      },
      ...outcome.fingerprint !== undefined && outcome.fingerprint !== ''
        ? { fingerprint: outcome.fingerprint }
        : {},
    }
    const next = { groups: state.groups, hosts: state.hosts.map(entry => (entry.id === id ? updated : entry)) }
    try {
      await write(next)
    } catch {
      // A failed write only costs the audit line; the test outcome stands.
    }
    return next
  }

  /**
   * Create one group.
   * @param name - display name.
   * @returns the new state, or a failure result.
   */
  async function addGroup(name) {
    const state = await load()
    if (state.groups.length >= MAX_GROUPS) {
      return failure('too-many-groups', `At most ${MAX_GROUPS} groups can be stored.`)
    }
    const checked = groupName(name, state.groups, undefined)
    if (checked.ok !== true) return checked
    const next = {
      groups: [...state.groups, { id: `g${randomBytes(4).toString('hex')}`, name: checked.name }],
      hosts: state.hosts,
    }
    try {
      await write(next)
    } catch (error) {
      return failure('write-failed', error instanceof Error ? error.message : String(error))
    }
    return success(next)
  }

  /**
   * Rename one group; hosts keep their membership.
   * @param id - group id.
   * @param name - new display name.
   * @returns the new state, or a failure result.
   */
  async function renameGroup(id, name) {
    const state = await load()
    if (!state.groups.some(group => group.id === id)) {
      return failure('unknown-group', 'That group no longer exists.')
    }
    const checked = groupName(name, state.groups, id)
    if (checked.ok !== true) return checked
    const next = {
      groups: state.groups.map(group => (group.id === id ? { ...group, name: checked.name } : group)),
      hosts: state.hosts,
    }
    try {
      await write(next)
    } catch (error) {
      return failure('write-failed', error instanceof Error ? error.message : String(error))
    }
    return success(next)
  }

  /**
   * Delete one group; its hosts stay configured and become ungrouped.
   * @param id - group id.
   * @returns the new state, or a failure result.
   */
  async function removeGroup(id) {
    const state = await load()
    if (!state.groups.some(group => group.id === id)) {
      return failure('unknown-group', 'That group no longer exists.')
    }
    const hosts = state.hosts.map((entry) => {
      if (entry.groupId !== id) return entry
      const next = { ...entry }
      delete next.groupId
      return next
    })
    const next = { groups: state.groups.filter(group => group.id !== id), hosts }
    try {
      await write(next)
    } catch (error) {
      return failure('write-failed', error instanceof Error ? error.message : String(error))
    }
    return success(next)
  }

  /**
   * Record that a host's stored public key was installed on the server.
   * @param id - host id.
   * @returns the new state, or undefined when the host vanished.
   */
  async function markKeyInstalled(id) {
    const state = await load()
    const current = state.hosts.find(entry => entry.id === id)
    if (current === undefined) return undefined
    const updated = { ...current, publicKeyInstalledAt: new Date().toISOString() }
    const next = { groups: state.groups, hosts: state.hosts.map(entry => (entry.id === id ? updated : entry)) }
    try {
      await write(next)
    } catch {
      // The key is already on the server; losing the timestamp is harmless.
    }
    return next
  }

  return {
    load,
    write,
    save,
    remove,
    recordTest,
    markKeyInstalled,
    addGroup,
    renameGroup,
    removeGroup,
  }
}
