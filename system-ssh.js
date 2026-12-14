/**
 * Local OpenSSH integration for the SSH servers bundle.
 *
 * The terminal behaviour this module reproduces is the one a user gets from a
 * bare `ssh root@192.168.1.123`: the key is not typed anywhere, it is taken
 * from the user's own local files. OpenSSH finds those by running the same
 * `ssh -G <destination>` that the terminal runs, which resolves `~/.ssh/config`
 * (including `Include`, `Match` and `IdentityFile`) and falls back to the
 * default `id_ed25519` / `id_ecdsa` / `id_rsa` names.
 *
 * Nothing here reads a private key into JavaScript. The keys are handed to
 * `ssh2` as file paths, so `ssh2` opens each file itself, which is also how a
 * passphrase-protected key keeps prompting through nothing but this pool.
 *
 * Agent mode differs from a terminal on purpose: `ssh.exe` prefers the agent,
 * but the agent on Windows is a service that must be running and enabled, so a
 * stopped agent would silently ignore the key files. Here the files are tried
 * first and the agent only after them, so a key that exists on disk always
 * works even when nothing is loaded into an agent.
 *
 * Only connection *parameters* are derived from `ssh -G`; the connection itself
 * is still made by `ssh2`, which keeps the host-key pinning and the jump-server
 * handling of the rest of this bundle.
 */

import { execFile } from 'node:child_process'
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'

/** Default key names OpenSSH tries, in its own order, when the config names none. */
const DEFAULT_KEY_NAMES = ['id_ed25519', 'id_ecdsa', 'id_rsa']

/** Default agent endpoint on Windows when `SSH_AUTH_SOCK` does not name one. */
const WINDOWS_AGENT_PIPE = '\\\\.\\pipe\\openssh-ssh-agent'

/** `ssh -G` is a local, offline computation; it must not delay a connection. */
const SSH_G_TIMEOUT_MS = 4_000

/** Cache of `ssh -G` results for one destination; the config can change mid-session. */
const TTL_MS = 30_000

/** Resolved destinations, keyed by lowercased `user@host:port`. */
const cache = new Map()

/** Whether each agent endpoint answered, so a stopped agent is not probed per hop. */
const agentCache = new Map()

/**
 * The local OpenSSH programs this module uses, or undefined when unavailable.
 * `ssh -G` and the key files are the only use, so a missing `ssh` degrades to
 * the stored-credential paths instead of failing the plugin.
 * @returns absolute program paths, or undefined.
 */
let toolsCache
export function opensshTools() {
  if (toolsCache !== undefined) return toolsCache
  const names = process.platform === 'win32'
    ? [join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'OpenSSH')]
    : []
  const found = {}
  for (const [key, program] of [['ssh', 'ssh'], ['sshKeygen', 'ssh-keygen']]) {
    let path
    for (const directory of names) {
      const candidate = join(directory, `${program}.exe`)
      if (existsSync(candidate)) {
        path = candidate
        break
      }
    }
    found[key] = path
  }
  toolsCache = found.ssh === undefined ? null : found
  return toolsCache
}

/**
 * Expand the leading `~` of a path the way OpenSSH reports it.
 * @param path - configured path.
 * @returns the absolute path.
 */
export function expandHomePath(path) {
  const trimmed = String(path ?? '').trim().replace(/^"(.*)"$/, '$1')
  if (trimmed === '~') return homedir()
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) return join(homedir(), trimmed.slice(2))
  return isAbsolute(trimmed) ? trimmed : resolve(trimmed)
}

/**
 * Turn the `ssh -G` text into a settings map plus the repeated values.
 *
 * Most OpenSSH keywords take the first occurrence, but `identityfile` is
 * printed once per candidate key and every line matters, so repeats are kept
 * separately instead of being collapsed.
 * @param text - standard output.
 * @returns the effective settings and the repeated keywords.
 */
function parseSshG(text) {
  const settings = new Map()
  const repeated = new Map()
  for (const line of String(text).split(/\r?\n/)) {
    const separator = line.indexOf(' ')
    if (separator <= 0) continue
    const key = line.slice(0, separator).toLowerCase()
    const value = line.slice(separator + 1).trim()
    if (!settings.has(key)) settings.set(key, value)
    const list = repeated.get(key)
    if (list === undefined) repeated.set(key, [value])
    else list.push(value)
  }
  return { settings, repeated }
}

/**
 * Run `ssh -G <destination>` for one stored host.
 * @param ssh - absolute `ssh` executable.
 * @param args - destination arguments.
 * @returns parsed settings, or undefined when ssh refused.
 */
function runSshG(ssh, args) {
  return new Promise((resolvePromise) => {
    execFile(ssh, args, {
      timeout: SSH_G_TIMEOUT_MS,
      windowsHide: true,
      maxBuffer: 4 * 1024 * 1024,
    }, (error, stdout) => {
      if (error !== null && error !== undefined) {
        resolvePromise(undefined)
        return
      }
      resolvePromise(parseSshG(stdout))
    })
  })
}

/**
 * Resolve how the local OpenSSH would connect to one destination.
 *
 * The destination is resolved twice and the results merged, because ssh2 needs
 * the *real* endpoint while key lookup needs ssh's *own* view of the key files:
 *
 * - by address (`user@host:port`): the same resolution a terminal performs, so
 *   the KeySource hints and the agent endpoint match what `ssh` would use;
 * - by exact host name (`ssh -G <host>`, the way the terminal is called): only
 *   the `identityfile` and `identityagent` lines are taken, because on this
 *   machine a `Host *` block may point `IdentityFile` at a key of *another*
 *   client (Tabby), which would be wrong to attribute to the user.
 * @param host - stored host.
 * @returns the resolved destination.
 */
export async function resolveSystemDestination(host) {
  const key = `${host.username}@${host.host}:${host.port}`.toLowerCase()
  const cached = cache.get(key)
  if (cached !== undefined && Date.now() - cached.at < TTL_MS) return cached.value
  const tools = opensshTools()
  const empty = {
    ssh: tools?.ssh ?? '',
    sshKeygen: tools?.sshKeygen ?? '',
    hostname: host.host,
    port: host.port,
    identityFiles: [],
    agent: defaultAgent(),
    unsupported: tools === null,
  }
  if (tools === null) return { ...empty, identityFiles: defaultKeyFiles() }
  const addressArgs = ['-G', '--', `${host.username}@${host.host}`, '-p', String(host.port)]
  const byAddress = await runSshG(tools.ssh, addressArgs)
  const byName = await runSshG(tools.ssh, ['-G', '--', host.host])
  const files = []
  const pushFiles = (parsed) => {
    if (parsed === undefined) return
    for (const value of parsed.repeated.get('identityfile') ?? []) {
      for (const entry of value.split(/\s+/)) {
        if (entry === '' || entry === 'none') continue
        const expanded = expandHomePath(entry)
        if (!files.includes(expanded)) files.push(expanded)
      }
    }
  }
  pushFiles(byName)
  pushFiles(byAddress)
  const settings = byAddress?.settings ?? byName?.settings
  const hostname = settings?.get('hostname') ?? host.host
  const port = Number(settings?.get('port')) || host.port
  const agentSetting = (byName?.settings.get('identityagent')
    ?? byAddress?.settings.get('identityagent')
    ?? '').trim()
  const agent = agentSetting === '' || agentSetting.toLowerCase() === 'ssh_auth_sock'
    ? defaultAgent()
    : agentSetting.toLowerCase() === 'none' ? '' : expandHomePath(agentSetting)
  const value = {
    ssh: tools.ssh,
    sshKeygen: tools.sshKeygen ?? '',
    hostname,
    port,
    identityFiles: files.length > 0 ? files : defaultKeyFiles(),
    agent,
    unsupported: false,
  }
  cache.set(key, { at: Date.now(), value })
  return value
}

/**
 * The default key files OpenSSH would try on its own.
 * @returns existing default key paths.
 */
function defaultKeyFiles() {
  return DEFAULT_KEY_NAMES
    .map(name => join(homedir(), '.ssh', name))
    .filter(path => existsSync(path))
}

/**
 * Where the local OpenSSH agent would be reached.
 * @returns the agent endpoint, or an empty string when none is configured.
 */
export function defaultAgent() {
  if (typeof process.env.SSH_AUTH_SOCK === 'string' && process.env.SSH_AUTH_SOCK !== '') {
    return process.env.SSH_AUTH_SOCK
  }
  return process.platform === 'win32' ? WINDOWS_AGENT_PIPE : ''
}

/**
 * The key chain offered to ssh2 for one host.
 *
 * Order matters and mirrors what the user expects: an explicitly stored private
 * key wins, then every local key file in OpenSSH's order, then the agent. Each
 * entry is either the stored key text or an absolute file path; ssh2 reads a
 * path itself, so no private key material enters this process.
 * @param host - stored host.
 * @param destination - resolved destination.
 * @returns ordered candidates.
 */
export function keyChain(host, destination) {
  const chain = []
  if (typeof host.privateKey === 'string' && host.privateKey !== '') {
    chain.push({ kind: 'stored', value: host.privateKey, label: 'stored private key' })
  }
  for (const file of destination.identityFiles) {
    chain.push({ kind: 'file', value: file, label: file })
  }
  if (destination.agent !== '') chain.push({ kind: 'agent', value: destination.agent, label: 'agent' })
  return chain
}

/**
 * Whether a local SSH agent is answering *and* holds at least one key.
 *
 * The endpoint on Windows is a fixed pipe name that exists even when the
 * `ssh-agent` service is stopped, so the path alone proves nothing. `ssh-add -l`
 * is the same check a terminal performs: exit 0 means keys are loaded, exit 1
 * means an agent answered but is empty, exit 2 means none did. An empty agent
 * cannot authenticate, so it is not offered as a candidate.
 * @param agent - agent endpoint.
 * @returns whether the agent can offer a key.
 */
export async function agentHasKeys(agent) {
  if (agent === '') return false
  const cached = agentCache.get(agent)
  if (cached !== undefined && Date.now() - cached.at < TTL_MS) return cached.value
  const tools = opensshTools()
  const sshAdd = tools?.ssh === undefined
    ? undefined
    : join(dirname(tools.ssh), process.platform === 'win32' ? 'ssh-add.exe' : 'ssh-add')
  if (sshAdd === undefined || !existsSync(sshAdd)) {
    agentCache.set(agent, { at: Date.now(), value: false })
    return false
  }
  const hasKeys = await new Promise((resolvePromise) => {
    execFile(sshAdd, ['-l'], {
      timeout: SSH_G_TIMEOUT_MS,
      windowsHide: true,
      env: { ...process.env, SSH_AUTH_SOCK: agent },
    }, (error) => {
      resolvePromise(error === null || error === undefined)
    })
  })
  agentCache.set(agent, { at: Date.now(), value: hasKeys })
  return hasKeys
}

/**
 * Invalidate a cached destination, for example after a key file appears.
 * @param host - stored host.
 */
export function forgetDestination(host) {
  cache.delete(`${host.username}@${host.host}:${host.port}`.toLowerCase())
  agentCache.clear()
}
