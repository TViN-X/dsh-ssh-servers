/**
 * SSH transport for the SSH servers bundle.
 *
 * One runtime dependency, `ssh2`, is loaded from the bundle's own
 * `node_modules` through `createRequire`, so the plugin works from a linked
 * local directory without touching the dsh installation's resolution.
 *
 * A connection may be authenticated with a password, with a private key
 * (optionally passphrase-protected), or with the local SSH agent. When a host
 * key fingerprint is stored, the server's key must match it exactly; otherwise
 * the first successful connection reports the observed fingerprint so the
 * panel can pin it after the fact.
 *
 * A host may name a jump server, and that jump server may name its own: the
 * route resolved by `route.js` is opened hop by hop, each later hop over an
 * SSH `direct-tcpip` channel through the previous one.
 */

import { createHash, randomBytes } from 'node:crypto'
import { spawn } from 'node:child_process'
import { appendFile, mkdir, readFile, rm } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { MAX_OUTPUT_BYTES } from './shared.js'
import { resolveRoute } from './route.js'
import { agentHasKeys, keyChain, opensshTools, resolveSystemDestination } from './system-ssh.js'

const require = createRequire(import.meta.url)

/** ssh2 module, loaded once on first use. */
let ssh2Runtime

/**
 * Load the `ssh2` dependency.
 * @returns the ssh2 module.
 */
function loadSsh2() {
  if (ssh2Runtime === undefined) {
    try {
      ssh2Runtime = require('ssh2')
    } catch (error) {
      throw new Error(
        'The ssh2 dependency is missing from the plugin directory. '
        + `Run "npm install --omit=optional" inside the bundle: ${error instanceof Error ? error.message : String(error)}`,
      )
    }
  }
  return ssh2Runtime
}

/**
 * Render a host key as the `SHA256:...` form `ssh-keygen -l` prints.
 * @param key - raw host key bytes.
 * @returns the fingerprint.
 */
export function fingerprintOf(key) {
  return `SHA256:${createHash('sha256').update(key).digest('base64').replace(/=+$/, '')}`
}

/**
 * Parse a private key so the panel refuses an unusable one at save time.
 * @param text - private key in OpenSSH or PEM form.
 * @param passphrase - optional passphrase.
 * @returns a problem description, or undefined when the key parses.
 */
export function validatePrivateKey(text, passphrase) {
  const { utils } = loadSsh2()
  let parsed
  try {
    parsed = utils.parseKey(text, passphrase === undefined || passphrase === '' ? undefined : passphrase)
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
  if (parsed instanceof Error) return parsed.message
  if (Array.isArray(parsed)) {
    const errors = parsed.filter(entry => entry instanceof Error)
    if (errors.length === parsed.length && errors.length > 0) return errors[0].message
  }
  return undefined
}

/**
 * Whether a pasted text looks like an OpenSSH public key line.
 * @param text - candidate text.
 * @returns true for `ssh-ed25519 AAAA…`, `ssh-rsa AAAA…`, and friends.
 */
export function looksLikePublicKey(text) {
  const trimmed = String(text ?? '').trim()
  return /^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-[a-z0-9-]+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+AAAA/.test(trimmed)
}

/**
 * Parse one OpenSSH public key line (`ssh-ed25519 AAAA… comment`).
 *
 * A public key authenticates nothing by itself: it is the half the server
 * stores in `authorized_keys`, so this module only validates, canonicalizes,
 * and fingerprints it.
 * @param text - pasted public key.
 * @returns `{ key, type, fingerprint, comment }`, or `{ error }` with a stable code.
 */
export function parsePublicKey(text) {
  const trimmed = String(text ?? '').trim()
  if (trimmed === '') return { error: 'public-key-empty' }
  if (trimmed.includes('PRIVATE KEY')) return { error: 'public-key-is-private' }
  if (!looksLikePublicKey(trimmed)) return { error: 'public-key-format' }
  const { utils } = loadSsh2()
  let parsed
  try {
    parsed = utils.parseKey(trimmed)
  } catch (error) {
    return { error: 'public-key-format', detail: error instanceof Error ? error.message : String(error) }
  }
  if (parsed instanceof Error) return { error: 'public-key-format', detail: parsed.message }
  if (Array.isArray(parsed)) parsed = parsed.find(entry => !(entry instanceof Error))
  if (parsed === undefined) return { error: 'public-key-format' }
  // A parsed public key carries no private material; a private key would.
  if (typeof parsed.isPrivateKey === 'function' && parsed.isPrivateKey() === true) {
    return { error: 'public-key-is-private' }
  }
  const type = typeof parsed.type === 'string' && parsed.type !== '' ? parsed.type : ''
  let blob
  try {
    blob = parsed.getPublicSSH()
  } catch {
    blob = undefined
  }
  if (type === '' || blob === undefined) return { error: 'public-key-format' }
  const comment = typeof parsed.comment === 'string' ? parsed.comment.trim() : ''
  const key = `${type} ${Buffer.from(blob).toString('base64')}${comment === '' ? '' : ` ${comment}`}`
  const fingerprint = `SHA256:${createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')}`
  return { key, type, fingerprint, comment }
}

/**
 * Append one public key to `~/.ssh/authorized_keys` on a server, idempotently.
 * The key line travels base64-encoded so no shell quoting can alter it.
 * @param host - target host (with its stored public key).
 * @param options - `{ hosts, timeoutMs }` for the jump route.
 * @returns `{ added, alreadyPresent, fingerprint }` after the remote command answers.
 */
export async function installPublicKey(host, options = {}) {
  const publicKey = typeof host.publicKey === 'string' ? host.publicKey.trim() : ''
  if (publicKey === '') throw new Error('This server has no public key stored.')
  const parsed = parsePublicKey(publicKey)
  if (parsed.error !== undefined) throw new Error('The stored public key could not be read.')
  const encoded = Buffer.from(`${parsed.key}\n`, 'utf8').toString('base64')
  const command = [
    'umask 077',
    'mkdir -p "$HOME/.ssh"',
    'chmod 700 "$HOME/.ssh"',
    'touch "$HOME/.ssh/authorized_keys"',
    'chmod 600 "$HOME/.ssh/authorized_keys"',
    `LINE=$(printf %s '${encoded}' | (base64 -d 2>/dev/null || base64 -D 2>/dev/null))`,
    'if [ -z "$LINE" ]; then echo SSH_KEY_DECODE_FAILED; exit 3; fi',
    'if grep -qxF "$LINE" "$HOME/.ssh/authorized_keys" 2>/dev/null; then echo SSH_KEY_PRESENT;',
    'else printf \'%s\\n\' "$LINE" >> "$HOME/.ssh/authorized_keys"; echo SSH_KEY_ADDED; fi',
  ].join('\n')
  const result = await execOnHost(host, command, {
    hosts: options.hosts,
    timeoutMs: options.timeoutMs,
  })
  const output = String(result.stdout ?? '')
  if (output.includes('SSH_KEY_DECODE_FAILED')) {
    throw new Error('The server could not decode the key (base64 is missing).')
  }
  if (result.exitCode !== 0 && !output.includes('SSH_KEY_')) {
    throw new Error(String(result.stderr ?? '').trim() || `The server answered with exit code ${result.exitCode}.`)
  }
  return {
    added: output.includes('SSH_KEY_ADDED'),
    alreadyPresent: output.includes('SSH_KEY_PRESENT'),
    fingerprint: parsed.fingerprint,
  }
}

/**
 * Turn an ssh2 or socket failure into one line a human can act on.
 * @param error - thrown or emitted error.
 * @param host - host being reached, for the address in the message.
 * @returns the description.
 */
export function describeError(error, host) {
  const raw = error instanceof Error ? error.message : String(error)
  const code = error !== null && typeof error === 'object' && 'code' in error ? String(error.code) : ''
  const target = host === undefined ? '' : ` (${host.host}:${host.port})`
  const via = host !== undefined && typeof host.jumpHostId === 'string' && host.jumpHostId !== ''
    ? ` through the jump server`
    : ''
  if (code === 'ECONNREFUSED' || /ECONNREFUSED|Connection refused/i.test(raw)) {
    return `Connection refused${target}.`
  }
  if (code === 'ENOTFOUND' || /ENOTFOUND|getaddrinfo/.test(raw)) return `The host name could not be resolved${target}.`
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') return `The host is unreachable${target}.`
  if (/Timed out while waiting for handshake|Timed out while waiting for socket/i.test(raw)) {
    return `The connection timed out${target}${via}.`
  }
  if (/All configured authentication methods failed|Permission denied/i.test(raw)) {
    return `Authentication failed${target}: the server did not accept any offered key or password. `
      + `Check that your public key is in ~/.ssh/authorized_keys on the server, and that the user name is right.`
  }
  if (/Encrypted private OpenSSH key|no passphrase/i.test(raw)) {
    return 'The private key is encrypted and the stored passphrase does not open it.'
  }
  if (/Host key verification failed|Host denied|host key/i.test(raw) && /verif|denied|mismatch/i.test(raw)) {
    return `The server host key does not match the pinned fingerprint${target}.`
  }
  if (/Channel open failure|administratively prohibited|forwarding failed/i.test(raw)) {
    return `The jump server refused to open a tunnel${target}: ${raw}`
  }
  return raw === '' ? `The SSH connection failed${target}.` : raw
}

/**
 * Offer the local key chain to ssh2, one candidate after another.
 *
 * ssh2 performs exactly one authentication attempt, so a chain has to be driven
 * here: `authHandler` yields `publickey` steps and ssh2 asks for a signed
 * attempt for each. ssh2 cannot open a key by path, so each file is read here
 * and only a key it can actually parse becomes a candidate — an unreadable or
 * encrypted file is skipped instead of aborting the whole chain, which is what
 * lets a passphrase-protected key be handled by the agent after it.
 * @param host - stored host.
 * @param destination - resolved local destination with its key files.
 * @returns the candidate list; the agent, when configured, is always last.
 */
async function localKeyCandidates(host, destination) {
  const candidates = []
  const agentAnswersNow = destination.agent === '' ? false : await agentHasKeys(destination.agent)
  for (const entry of keyChain(host, destination)) {
    if (entry.kind === 'stored') {
      candidates.push({
        credential: entry.value,
        passphrase: host.passphrase,
        label: entry.label,
      })
      continue
    }
    if (entry.kind === 'agent') {
      // An agent that is not answering must not consume the single attempt
      // ssh2 makes, or a stopped service would hide a working key file.
      if (agentAnswersNow) candidates.push({ agent: entry.value, label: entry.label })
      continue
    }
    let text
    try {
      text = await readFile(entry.value, 'utf8')
    } catch {
      continue
    }
    // An encrypted key cannot be opened here without a passphrase, so it is left
    // to the agent rather than reported as a broken chain.
    if (validatePrivateKey(text, undefined) !== undefined) continue
    candidates.push({ credential: text, label: entry.label })
  }
  return candidates
}

/**
 * Build the ssh2 connection options for one host.
 * @param host - stored host with its secret material.
 * @param sock - existing stream to tunnel through, if any.
 * @param readyTimeout - handshake deadline.
 * @param candidates - local-key candidates, already resolved by the caller.
 * @returns the options object.
 */
function connectionOptions(host, sock, readyTimeout, candidates) {
  const config = {
    username: host.username,
    readyTimeout,
    keepaliveInterval: 15_000,
    keepaliveCountMax: 2,
    ...sock === undefined ? { host: host.host, port: host.port } : { sock },
  }
  if (host.auth === 'password' && typeof host.password === 'string') {
    config.password = host.password
    // Otherwise a server that offers only keyboard-interactive cannot log in.
    config.tryKeyboard = true
    return config
  }
  if (host.auth === 'key' && typeof host.privateKey === 'string') {
    config.privateKey = host.privateKey
    if (typeof host.passphrase === 'string' && host.passphrase !== '') config.passphrase = host.passphrase
    return config
  }
  if (host.auth === 'agent' || host.auth === 'system') {
    if (candidates === undefined || candidates.length === 0) {
      throw new Error(
        'No usable local SSH key was found. Expected ~/.ssh/id_ed25519, a key named in ~/.ssh/config, '
        + 'or a running SSH agent. Create one with ssh-keygen, or paste a private key instead.',
      )
    }
    let index = 0
    // ssh2 calls this once per offered method; the chain advances only when a
    // candidate is rejected, so a working key is never tried twice.
    config.authHandler = (methodsLeft, partialSuccess, callback) => {
      while (index < candidates.length) {
        const candidate = candidates[index]
        index += 1
        if (candidate.agent !== undefined) {
          if (methodsLeft === null || methodsLeft.includes('publickey') || methodsLeft.includes('none')) {
            callback({ type: 'agent', agent: candidate.agent, username: host.username })
            return
          }
          continue
        }
        callback({
          type: 'publickey',
          username: host.username,
          key: candidate.credential,
          ...candidate.passphrase === undefined || candidate.passphrase === ''
            ? {}
            : { passphrase: candidate.passphrase },
        })
        return
      }
      callback(false)
    }
    return config
  }
  throw new Error('This server has no usable credential: re-save it in the SSH Servers panel.')
}

/**
 * Open and authenticate one hop.
 * @param host - stored host, including its secret material.
 * @param sock - stream to tunnel through, when this hop is not the first.
 * @param options - handshake deadline and the resolved local-key candidates.
 * @returns the connected client and the server's observed fingerprint.
 */
function openClient(host, sock, options) {
  const { Client } = loadSsh2()
  return new Promise((resolve, reject) => {
    const client = new Client()
    let fingerprint = ''
    let settled = false
    let config
    try {
      config = connectionOptions(host, sock, options.readyTimeoutMs, options.candidates)
    } catch (error) {
      reject(error)
      return
    }
    config.hostVerifier = (key) => {
      fingerprint = fingerprintOf(key)
      if (typeof host.fingerprint === 'string' && host.fingerprint !== '') {
        return fingerprint === host.fingerprint
      }
      return true
    }
    const fail = (error) => {
      if (settled) return
      settled = true
      try {
        client.destroy()
      } catch {
        // Destroying an unopened client has nothing left to fail.
      }
      reject(new Error(describeError(error, host)))
    }
    client.on('keyboard-interactive', (_name, _instructions, _language, prompts, finish) => {
      if (host.auth !== 'password' || typeof host.password !== 'string') {
        finish([])
        return
      }
      finish(prompts.map(() => host.password))
    })
    client.on('ready', () => {
      if (settled) return
      settled = true
      resolve({ client, fingerprint })
    })
    client.on('error', fail)
    client.on('close', () => {
      if (!settled) fail(new Error('The SSH server closed the connection before authentication finished.'))
    })
    try {
      client.connect(config)
    } catch (error) {
      fail(error)
    }
  })
}

/**
 * Ask one connected hop for a TCP tunnel to the next hop.
 * @param client - connected client to forward through.
 * @param host - next hop, whose address and port are the tunnel target.
 * @returns the tunnelled stream.
 */
function forwardThrough(client, host) {
  return new Promise((resolve, reject) => {
    client.forwardOut('127.0.0.1', 0, host.host, host.port, (error, stream) => {
      if (error) {
        reject(new Error(describeError(error, host)))
        return
      }
      resolve(stream)
    })
  })
}

/**
 * Open every hop of one route and stop at the target.
 * @param route - resolved route, outermost host first.
 * @param timeoutMs - per-hop handshake deadline.
 * @returns the target client, its fingerprint, and every client to close.
 */
async function openRoute(route, timeoutMs) {
  const readyTimeoutMs = Math.max(5_000, Math.min(timeoutMs, 30_000))
  const opened = []
  let sock
  try {
    for (let index = 0; index < route.length; index += 1) {
      const hop = route[index]
      // Only a local-key hop needs the local key material; password and
      // stored-key hops must not pay for an `ssh -G` run they never read.
      const candidates = hop.auth === 'agent' || hop.auth === 'system'
        ? await localKeyCandidates(hop, await resolveSystemDestination(hop))
        : undefined
      const connection = await openClient(hop, sock, { readyTimeoutMs, candidates })
      opened.push(connection.client)
      if (index === route.length - 1) {
        return { client: connection.client, fingerprint: connection.fingerprint, opened }
      }
      sock = await forwardThrough(connection.client, route[index + 1])
    }
  } catch (error) {
    closeAll(opened)
    throw error
  }
  closeAll(opened)
  throw new Error('The SSH route contained no target server.')
}

/**
 * Close clients from the target back to the outermost hop.
 * @param clients - clients opened for one route.
 */
function closeAll(clients) {
  for (const client of [...clients].reverse()) {
    try {
      client.end()
    } catch {
      // An already-destroyed client needs no end.
    }
  }
}

/**
 * Run one command over an authenticated client.
 * @param client - connected client.
 * @param command - shell command text.
 * @param options - deadline, cancellation, and the clock origin.
 * @returns collected output.
 */
function runCommand(client, command, options) {
  return new Promise((resolve, reject) => {
    let stdout = ''
    let stderr = ''
    let outBytes = 0
    let errBytes = 0
    let truncated = false
    let settled = false
    let timer
    const cleanup = () => {
      clearTimeout(timer)
      options.signal?.removeEventListener('abort', onAbort)
    }
    const settle = (finish, value) => {
      if (settled) return
      settled = true
      cleanup()
      finish(value)
    }
    const stop = (error) => {
      try {
        client.destroy()
      } catch {
        // The client may already be closed.
      }
      settle(reject, error)
    }
    const onAbort = () => stop(new Error('The SSH command was cancelled.'))
    timer = setTimeout(() => {
      stop(new Error(`The SSH command did not finish within ${options.timeoutMs} ms.`))
    }, options.timeoutMs)
    options.signal?.addEventListener('abort', onAbort, { once: true })
    client.exec(command, (error, stream) => {
      if (error) {
        stop(error instanceof Error ? error : new Error(String(error)))
        return
      }
      stream.on('data', (chunk) => {
        if (outBytes >= MAX_OUTPUT_BYTES) {
          truncated = true
          return
        }
        const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk)
        outBytes += Buffer.byteLength(text)
        stdout += text
      })
      stream.stderr.on('data', (chunk) => {
        if (errBytes >= MAX_OUTPUT_BYTES) {
          truncated = true
          return
        }
        const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk)
        errBytes += Buffer.byteLength(text)
        stderr += text
      })
      stream.on('close', (code, signal) => {
        settle(resolve, {
          stdout,
          stderr,
          exitCode: Number.isInteger(code) ? code : null,
          signal: typeof signal === 'string' ? signal : null,
          truncated,
          durationMs: Date.now() - options.startedAt,
        })
      })
      stream.on('error', (streamError) => {
        stop(streamError instanceof Error ? streamError : new Error(String(streamError)))
      })
    })
  })
}

/**
 * The plugin's own known_hosts file for connections made by the local ssh.
 *
 * Keeping it separate leaves the user's own known_hosts untouched, so the
 * plugin can only ever pin what it verified itself.
 * @returns the absolute path.
 */
function pluginKnownHosts() {
  return join(tmpdir(), 'dsh-ssh-servers', 'known_hosts')
}

/**
 * The name under which known_hosts records one destination.
 * @param destination - resolved local destination.
 * @returns the name, bracketed when the port is not 22.
 */
function knownHostsName(destination) {
  return destination.port === 22 ? destination.hostname : `[${destination.hostname}]:${destination.port}`
}

/**
 * Quote one path for an OpenSSH option value.
 * @param path - absolute path.
 * @returns the value, double-quoted only when it needs to be.
 */
function optionPath(path) {
  if (path.includes('"')) throw new Error(`An OpenSSH option path cannot contain a double quote: ${path}`)
  return /\s/.test(path) ? `"${path}"` : path
}

/**
 * Run one local OpenSSH program and collect its output.
 * @param executable - absolute program path.
 * @param args - argument list.
 * @param options - deadline, cancellation, and the maximum collected bytes.
 * @returns the collected outcome.
 */
function runLocal(executable, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, {
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const maxBytes = options.maxBytes ?? MAX_OUTPUT_BYTES
    let stdout = ''
    let stderr = ''
    let truncated = false
    let settled = false
    const timer = options.timeoutMs === undefined
      ? undefined
      : setTimeout(() => {
        try {
          child.kill()
        } catch {
          // A process that already exited needs no kill.
        }
        settle(reject, new Error(`The local ssh program did not finish within ${options.timeoutMs} ms; the connection timed out.`))
      }, options.timeoutMs)
    const onAbort = () => {
      try {
        child.kill()
      } catch {
        // See above.
      }
      settle(reject, new Error('The SSH command was cancelled.'))
    }
    function settle(finish, value) {
      if (settled) return
      settled = true
      clearTimeout(timer)
      options.signal?.removeEventListener('abort', onAbort)
      finish(value)
    }
    options.signal?.addEventListener('abort', onAbort, { once: true })
    child.stdout.on('data', (chunk) => {
      if (Buffer.byteLength(stdout) >= maxBytes) {
        truncated = true
        return
      }
      stdout += chunk.toString('utf8')
    })
    child.stderr.on('data', (chunk) => {
      if (Buffer.byteLength(stderr) >= maxBytes) {
        truncated = true
        return
      }
      stderr += chunk.toString('utf8')
    })
    child.on('error', (error) => settle(reject, error))
    child.on('close', (code) => {
      settle(resolve, { exitCode: Number.isInteger(code) ? code : null, stdout, stderr, truncated })
    })
  })
}

/**
 * Fingerprint the host key ssh recorded in one scratch known_hosts file.
 * @param destination - resolved local destination.
 * @param scratch - file ssh wrote.
 * @returns the recorded line and its `SHA256:` fingerprint, if any.
 */
async function fingerprintScratch(destination, scratch) {
  let text
  try {
    text = await readFile(scratch, 'utf8')
  } catch {
    return undefined
  }
  const line = text.split(/\r?\n/).map(entry => entry.trim()).find(entry => entry !== '' && !entry.startsWith('#'))
  if (line === undefined) return undefined
  const tools = opensshTools()
  if (tools?.sshKeygen === undefined) return undefined
  const printed = await new Promise((resolve) => {
    const child = spawn(tools.sshKeygen, ['-l', '-f', '-'], { windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
    let out = ''
    child.stdout.on('data', chunk => { out += chunk.toString('utf8') })
    child.on('error', () => resolve(''))
    child.on('close', () => resolve(out))
    child.stdin.end(`${line}\n`)
  })
  const [, fingerprint] = /^\d+ (SHA256:\S+) /.exec(String(printed).trim()) ?? []
  if (fingerprint === undefined) return undefined
  return { line, fingerprint }
}

/**
 * Fetch and check a destination's host key before a connection uses it.
 *
 * Fetching is unauthenticated, so it cannot leak a credential; the pin decides
 * whether the key is accepted. A first connection records what it saw, which is
 * the same after-the-fact pinning the ssh2 path performs.
 * @param host - target host whose pin applies.
 * @param destination - resolved local destination.
 * @param timeoutMs - probe deadline.
 * @returns the observed fingerprint.
 */
async function verifyHostKey(host, destination, timeoutMs) {
  const tools = opensshTools()
  if (tools === null) throw new Error('The local OpenSSH client is not available.')
  const known = pluginKnownHosts()
  const name = knownHostsName(destination)
  if (host.fingerprint !== undefined && host.fingerprint !== '') {
    // Already recorded by an earlier connection: ssh enforces the match itself.
    const recorded = await runLocal(tools.sshKeygen, ['-F', name, '-f', known], { timeoutMs: 10_000 })
      .catch(() => undefined)
    if (recorded !== undefined && recorded.exitCode === 0 && recorded.stdout.trim() !== '') {
      return host.fingerprint
    }
  }
  await mkdir(dirname(known), { recursive: true })
  const scratch = `${known}.probe-${randomBytes(6).toString('hex')}`
  try {
    const probe = await runLocal(tools.ssh, [
      '-T',
      '-o', 'BatchMode=yes',
      '-o', 'StrictHostKeyChecking=accept-new',
      '-o', 'HashKnownHosts=no',
      '-o', `UserKnownHostsFile=${optionPath(scratch)}`,
      '-o', `GlobalKnownHostsFile=${optionPath(`${scratch}.global`)}`,
      '-o', 'ControlPath=none',
      '-o', 'PreferredAuthentications=none',
      '-o', 'ConnectTimeout=10',
      ...destination.port === 22 ? [] : ['-p', String(destination.port)],
      '--', `${host.username}@${destination.hostname}`,
      'true',
    ], { timeoutMs: Math.min(timeoutMs, 15_000), maxBytes: 32 * 1024 })
    const observed = await fingerprintScratch(destination, scratch)
    if (observed === undefined) {
      const detail = probe.stderr.trim()
      throw new Error(detail === ''
        ? `The host key of ${name} could not be fetched.`
        : describeError(new Error(detail), host))
    }
    if (host.fingerprint !== undefined && host.fingerprint !== '' && host.fingerprint !== observed.fingerprint) {
      throw new Error(
        `The server host key does not match the pinned fingerprint (${name}: `
        + `expected ${host.fingerprint}, got ${observed.fingerprint}).`,
      )
    }
    await appendFile(known, `${observed.line}\n`, { mode: 0o600 })
    return observed.fingerprint
  } finally {
    await rm(scratch, { force: true })
    await rm(`${scratch}.global`, { force: true })
  }
}

/**
 * Run one command through the local OpenSSH client, exactly as a terminal would.
 *
 * Using the real program is what makes `~/.ssh/config`, `IdentityFile`,
 * `ProxyJump`, the local key files and a running agent all behave the way the
 * user already knows, without this plugin restating any of those rules.
 * @param route - resolved route, outermost host first.
 * @param command - shell command text.
 * @param options - deadline, cancellation, and the clock origin.
 * @returns collected output plus the observed host key fingerprint.
 */
async function execViaSystemSsh(route, command, options) {
  const tools = opensshTools()
  if (tools === null) throw new Error('The local OpenSSH client is not available.')
  const target = route[route.length - 1]
  const destination = await resolveSystemDestination(target)
  const fingerprint = await verifyHostKey(target, destination, options.timeoutMs)
  const known = pluginKnownHosts()
  // Every hop but the target is crossed by the client's own jump support, so a
  // stored jump server behaves the same here as it does over ssh2.
  const jumps = route.slice(0, -1).map((hop) => {
    const port = Number(hop.port) || 22
    return port === 22 ? `${hop.username}@${hop.host}` : `${hop.username}@${hop.host}:${port}`
  })
  const args = [
    '-T',
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=yes',
    '-o', `UserKnownHostsFile=${optionPath(known)}`,
    '-o', 'ConnectTimeout=15',
    '-o', 'ServerAliveInterval=15',
    ...jumps.length === 0 ? [] : ['-J', jumps.join(',')],
    ...Number(target.port) === 22 ? [] : ['-p', String(target.port)],
    '--', `${target.username}@${target.host}`,
    command,
  ]
  const result = await runLocal(tools.ssh, args, {
    timeoutMs: options.timeoutMs,
    signal: options.signal,
    maxBytes: MAX_OUTPUT_BYTES,
  })
  // ssh reports its own failures on stderr, and the remote command's status is a
  // result rather than a failure — so only ssh's own wording is treated as one,
  // and only while nothing reached standard output.
  const sshFailure = /^(?:ssh: |[\w.@%:\[\]-]+: (?:Permission denied|Connection (?:refused|closed|timed out)|Host key verification failed|No route to host)|Host key verification failed\.|No such identity)/m
  const failedToConnect = result.stdout === '' && sshFailure.test(result.stderr)
  if (failedToConnect) {
    throw new Error(describeError(new Error(result.stderr.trim()), target))
  }
  return {
    stdout: result.stdout,
    stderr: result.stderr,
    exitCode: result.exitCode,
    signal: null,
    truncated: result.truncated,
    durationMs: Date.now() - options.startedAt,
    fingerprint,
  }
}

/**
 * Execute one command on one stored host, crossing its jump servers.
 * @param host - stored host.
 * @param command - shell command text.
 * @param options - deadline, cancellation, and the configured hosts.
 * @returns collected output plus the observed host key fingerprint.
 */
export async function execOnHost(host, command, options = {}) {
  const hosts = Array.isArray(options.hosts) && options.hosts.length > 0 ? options.hosts : [host]
  const routed = resolveRoute(host, hosts)
  if (routed.ok !== true) throw new Error(routed.message)
  const timeoutMs = options.timeoutMs
  const startedAt = Date.now()
  // `system` keeps the terminal's own configuration by running the real ssh
  // program; `agent` stays on ssh2 with the resolved local key files. When no
  // ssh program is installed, a `system` host falls back to the ssh2 chain
  // instead of failing, because both mean "use the keys on this computer".
  const viaSystem = host.auth === 'system' && opensshTools() !== null
  if (viaSystem) {
    const result = await execViaSystemSsh(routed.route, command, {
      timeoutMs,
      signal: options.signal,
      startedAt,
    })
    return { ...result, hops: routed.route.length - 1 }
  }
  const opened = await openRoute(routed.route, timeoutMs)
  try {
    const result = await runCommand(opened.client, command, {
      timeoutMs,
      signal: options.signal,
      startedAt,
    })
    return { ...result, fingerprint: opened.fingerprint, hops: routed.route.length - 1 }
  } finally {
    closeAll(opened.opened)
  }
}

/**
 * Verify that a stored host answers: authenticate and run the smallest command
 * both POSIX shells and cmd.exe understand.
 * @param host - stored host.
 * @param hosts - every configured host, for a jump route.
 * @returns the measurement the panel records.
 */
export async function testHost(host, hosts) {
  const startedAt = Date.now()
  try {
    const result = await execOnHost(host, 'echo ok', { timeoutMs: 30_000, hosts })
    const latencyMs = Date.now() - startedAt
    const ok = result.exitCode === 0
    const hops = result.hops === undefined || result.hops === 0
      ? ''
      : ` through ${result.hops} jump server${result.hops === 1 ? '' : 's'}`
    return {
      ok,
      latencyMs,
      fingerprint: result.fingerprint,
      message: ok
        ? `Connected in ${latencyMs} ms${hops}`
        : `Connected in ${latencyMs} ms, but "echo ok" exited with code ${result.exitCode ?? 'unknown'}`,
    }
  } catch (error) {
    return {
      ok: false,
      latencyMs: Date.now() - startedAt,
      message: describeError(error, host),
    }
  }
}
