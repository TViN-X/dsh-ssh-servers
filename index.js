/**
 * Host half of the SSH servers bundle.
 *
 * Two surfaces share one authority — the credential-backed host store:
 *
 * 1. A JSON endpoint under `/ssh-servers/api` that the left-sidebar panel uses
 *    to manage groups, list, add, edit, delete, and test servers. It is fenced
 *    by the composition's connection service (Host/Origin checks and the
 *    browser login cookie), so another local process or another site cannot
 *    drive it.
 * 2. Two agent tools. `ssh_servers` names the configured servers (id, label,
 *    group, jump label, note) without revealing addresses or users;
 *    `ssh_exec` runs one command on one named server — through its jump
 *    servers when configured — and returns only its output. Neither tool, nor
 *    any model-visible value, ever carries a password, a private key, or a
 *    passphrase.
 */

import { appendFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'

import {
  ACTIONS, API_PATH, DEFAULT_TIMEOUT_MS, MAX_BODY_BYTES, MAX_TIMEOUT_MS, PANEL_ID,
} from './shared.js'
import { agentView, createStore, indexState, publicView } from './store.js'
import { describeError, execOnHost, installPublicKey, testHost } from './ssh.js'
import { resolveSystemDestination, agentHasKeys } from './system-ssh.js'

/** Stable Loader identity. */
export const name = 'ssh-servers'

/** The tool registry is the only service this plugin cannot run without. */
export const inject = ['tools']

/**
 * Where the browser half's own load and apply reports land. The renderer has no
 * console the Host can read, so the bundle posts its failures here instead.
 */
const CLIENT_LOG = join(tmpdir(), 'dsh-ssh-servers-client.log')

/**
 * Answer one request with JSON.
 * @param res - response to own.
 * @param status - HTTP status.
 * @param payload - JSON body.
 */
function sendJson(res, status, payload) {
  res.statusCode = status
  res.setHeader('content-type', 'application/json; charset=utf-8')
  res.setHeader('cache-control', 'no-store')
  res.end(JSON.stringify(payload))
}

/**
 * Project one persisted state onto the wire.
 * @param state - groups and hosts.
 * @returns the payload the panel and the picker read.
 */
function statePayload(state) {
  const index = indexState(state)
  return {
    ok: true,
    groups: state.groups,
    hosts: state.hosts.map(host => publicView(host, index)),
  }
}

/**
 * Collect a bounded UTF-8 body.
 * @param req - incoming request.
 * @returns the text, or null when the body exceeds the ceiling.
 */
async function readBody(req) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.byteLength
    if (size > MAX_BODY_BYTES) {
      req.resume()
      return null
    }
    chunks.push(chunk)
  }
  return Buffer.concat(chunks, size).toString('utf8')
}

/**
 * Resolve a tool-supplied server reference.
 * @param hosts - stored hosts.
 * @param reference - host id, or an exact label.
 * @returns the host, or undefined.
 */
function resolveHost(hosts, reference) {
  const wanted = reference.trim()
  if (wanted === '') return undefined
  const byId = hosts.find(entry => entry.id === wanted)
  if (byId !== undefined) return byId
  const lowered = wanted.toLowerCase()
  return hosts.find(entry => entry.label.toLowerCase() === lowered)
}

/**
 * Register the endpoint and the agent tools.
 * @param ctx - plugin context.
 */
export function apply(ctx) {
  const store = createStore(ctx)

  /* ---------------------------------------------------------------- tools */

  const listTool = {
    name: 'ssh_servers',
    description: 'List the SSH servers the user configured in the SSH Servers panel, grouped as the user grouped them. '
      + 'Returns each server id, label, group, jump-server label ("via"), and note only: addresses, user names, '
      + 'passwords, and keys are private to the user and are never returned. Use the id with ssh_exec.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          hosts: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                id: { type: 'string' },
                label: { type: 'string' },
                group: { type: 'string' },
                via: { type: 'string' },
                note: { type: 'string' },
              },
              required: ['id', 'label', 'group', 'via', 'note'],
            },
          },
        },
        required: ['hosts'],
      },
      render(_args, value) {
        const hosts = Array.isArray(value?.hosts) ? value.hosts : []
        if (hosts.length === 0) return [{ type: 'text', text: 'No SSH servers are configured.' }]
        return [{
          type: 'text',
          text: hosts.map((host) => {
            const group = host.group === '' ? '' : ` [${host.group}]`
            const via = host.via === '' ? '' : ` via ${host.via}`
            const note = host.note === '' ? '' : ` — ${host.note}`
            return `${host.id} — ${host.label}${group}${via}${note}`
          }).join('\n'),
        }]
      },
    },
    async execute() {
      const state = await store.load()
      const index = indexState(state)
      return { hosts: state.hosts.map(host => agentView(host, index)) }
    },
  }

  const execTool = {
    name: 'ssh_exec',
    description: 'Run one shell command on a server the user configured in the SSH Servers panel. '
      + 'The server is addressed by the id from ssh_servers (or its exact label); jump servers configured '
      + 'for it are crossed automatically. Credentials stay on the host and are never visible here. '
      + 'Returns the exit code plus collected stdout and stderr.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        host: {
          type: 'string',
          description: 'Server id returned by ssh_servers, or its exact label.',
        },
        command: {
          type: 'string',
          description: 'Shell command line to run on the server.',
        },
        timeoutMs: {
          type: 'integer',
          description: `Optional deadline in milliseconds (default ${DEFAULT_TIMEOUT_MS}).`,
        },
      },
      required: ['host', 'command'],
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          host: { type: 'string' },
          exitCode: { type: 'integer' },
          stdout: { type: 'string' },
          stderr: { type: 'string' },
          truncated: { type: 'boolean' },
          durationMs: { type: 'integer' },
        },
        required: ['host', 'stdout', 'stderr', 'truncated', 'durationMs'],
      },
      render(args, value) {
        const command = typeof args?.command === 'string' ? args.command : ''
        const label = typeof value?.host === 'string' ? value.host : 'server'
        const lines = [`$ ${command}`.trim(), `[${label}] exit ${value?.exitCode ?? 'unknown'} in ${value?.durationMs ?? 0} ms`]
        if (typeof value?.stdout === 'string' && value.stdout !== '') lines.push(value.stdout.replace(/\s+$/, ''))
        if (typeof value?.stderr === 'string' && value.stderr !== '') {
          lines.push('stderr:', value.stderr.replace(/\s+$/, ''))
        }
        if (value?.truncated === true) lines.push('(output truncated)')
        return [{ type: 'text', text: lines.join('\n') }]
      },
    },
    async execute(args, exec) {
      const reference = typeof args?.host === 'string' ? args.host.trim() : ''
      const command = typeof args?.command === 'string' ? args.command : ''
      if (reference === '') throw new Error('ssh_exec requires a server id or label.')
      if (command.trim() === '') throw new Error('ssh_exec requires a non-empty command.')
      const requested = Number(args?.timeoutMs)
      const timeoutMs = Number.isFinite(requested) && requested > 0
        ? Math.min(Math.max(Math.trunc(requested), 1_000), MAX_TIMEOUT_MS)
        : DEFAULT_TIMEOUT_MS
      const state = await store.load()
      const host = resolveHost(state.hosts, reference)
      if (host === undefined) {
        const known = state.hosts.map(entry => entry.id).join(', ')
        throw new Error(known === ''
          ? `${reference} is not configured. No SSH servers are configured in the SSH Servers panel.`
          : `${reference} is not configured. Known server ids: ${known}.`)
      }
      exec.signal?.throwIfAborted()
      try {
        const result = await execOnHost(host, command, {
          timeoutMs,
          signal: exec.signal,
          hosts: state.hosts,
        })
        return {
          host: host.id,
          ...result.exitCode === null ? {} : { exitCode: result.exitCode },
          stdout: result.stdout,
          stderr: result.stderr,
          truncated: result.truncated,
          durationMs: result.durationMs,
        }
      } catch (error) {
        throw new Error(describeError(error, host))
      }
    },
  }

  ctx.effect(() => ctx.tools.register(listTool), 'ssh-servers: ssh_servers tool')
  ctx.effect(() => ctx.tools.register(execTool), 'ssh-servers: ssh_exec tool')

  /* ------------------------------------------------------------- endpoint */

  // The carrier owns request trust: a route defaults to `auth: 'required'`, so
  // the connection service's Host/Origin fence and the browser credential check
  // both run before this handler. Do not hand-roll that fence here — an older
  // `connection.requestRejection` helper no longer exists.
  ctx.inject(['webServer'], (inner) => {
    const route = {
      kind: 'exact',
      path: API_PATH,
      auth: 'required',
      handler: async (req, res) => {
        if (req.method !== 'POST') {
          res.statusCode = 405
          res.setHeader('allow', 'POST')
          res.end()
          return
        }
        const essence = String(req.headers['content-type']).split(';', 1)[0]?.trim().toLowerCase()
        if (essence !== 'application/json') {
          sendJson(res, 415, { ok: false, code: 'unsupported-media-type', message: 'content-type must be application/json' })
          return
        }
        let text
        try {
          text = await readBody(req)
        } catch {
          sendJson(res, 400, { ok: false, code: 'bad-request', message: 'The request body could not be read.' })
          return
        }
        if (text === null) {
          sendJson(res, 413, { ok: false, code: 'payload-too-large', message: 'The request body is too large.' })
          return
        }
        let body
        try {
          body = JSON.parse(text)
        } catch {
          sendJson(res, 400, { ok: false, code: 'bad-request', message: 'The request body must be JSON.' })
          return
        }
        if (body === null || typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { ok: false, code: 'bad-request', message: 'The request body must be a JSON object.' })
          return
        }
        if (!ACTIONS.includes(body.action)) {
          sendJson(res, 400, { ok: false, code: 'bad-request', message: `Unknown action: ${String(body.action)}` })
          return
        }
        try {
          if (body.action === 'client-log') {
            try {
              await appendFile(CLIENT_LOG, `${JSON.stringify({
                at: new Date().toISOString(),
                phase: typeof body.phase === 'string' ? body.phase : 'unknown',
                detail: typeof body.detail === 'string' ? body.detail.slice(0, 8000) : '',
              })}\n`, 'utf8')
            } catch {
              // A log that cannot be written must not break the endpoint.
            }
            sendJson(res, 200, { ok: true })
            return
          }
          if (body.action === 'list') {
            sendJson(res, 200, statePayload(await store.load()))
            return
          }
          if (body.action === 'save') {
            const result = await store.save(body.host)
            sendJson(res, 200, result.ok === true ? statePayload(result.state) : result)
            return
          }
          if (body.action === 'delete') {
            const result = await store.remove(typeof body.id === 'string' ? body.id : '')
            sendJson(res, 200, result.ok === true ? statePayload(result.state) : result)
            return
          }
          if (body.action === 'group-add') {
            const result = await store.addGroup(body.name)
            sendJson(res, 200, result.ok === true ? statePayload(result.state) : result)
            return
          }
          if (body.action === 'group-rename') {
            const result = await store.renameGroup(
              typeof body.id === 'string' ? body.id : '',
              body.name,
            )
            sendJson(res, 200, result.ok === true ? statePayload(result.state) : result)
            return
          }
          if (body.action === 'group-delete') {
            const result = await store.removeGroup(typeof body.id === 'string' ? body.id : '')
            sendJson(res, 200, result.ok === true ? statePayload(result.state) : result)
            return
          }
          if (body.action === 'test') {
            const state = await store.load()
            const host = typeof body.id === 'string'
              ? state.hosts.find(entry => entry.id === body.id)
              : undefined
            if (host === undefined) {
              sendJson(res, 200, { ok: false, code: 'unknown-host', message: 'That server no longer exists.' })
              return
            }
            const outcome = await testHost(host, state.hosts)
            const nextState = await store.recordTest(host.id, outcome)
            sendJson(res, 200, {
              ...statePayload(nextState ?? state),
              test: { ok: outcome.ok, latencyMs: outcome.latencyMs, message: outcome.message },
            })
            return
          }
          if (body.action === 'probe-keys') {
            // The panel asks what a local-key host would be offered before it is
            // saved: which key files OpenSSH resolves and whether an agent exists.
            const candidate = {
              username: typeof body.username === 'string' ? body.username.trim() : '',
              host: typeof body.host === 'string' ? body.host.trim() : '',
              port: Number(body.port) || 22,
            }
            if (candidate.username === '' || candidate.host === '') {
              sendJson(res, 200, { ok: false, code: 'invalid-input', message: 'Enter the address and the user name first.' })
              return
            }
            const destination = await resolveSystemDestination(candidate)
            const files = destination.identityFiles.filter(file => existsSync(file))
            const agentReady = destination.agent === '' ? false : await agentHasKeys(destination.agent)
            sendJson(res, 200, {
              ok: true,
              available: destination.unsupported !== true,
              files: files.map(file => ({ path: file, name: basename(file) })),
              agent: agentReady,
              agentPath: destination.agent,
              ssh: destination.ssh,
            })
            return
          }
          if (body.action === 'install-key') {
            const state = await store.load()
            const host = typeof body.id === 'string'
              ? state.hosts.find(entry => entry.id === body.id)
              : undefined
            if (host === undefined) {
              sendJson(res, 200, { ok: false, code: 'unknown-host', message: 'That server no longer exists.' })
              return
            }
            if (typeof host.publicKey !== 'string' || host.publicKey === '') {
              sendJson(res, 200, {
                ok: false, code: 'public-key-required', message: 'This server has no public key stored.',
              })
              return
            }
            const installed = await installPublicKey(host, {
              hosts: state.hosts,
              timeoutMs: DEFAULT_TIMEOUT_MS,
            })
            const nextState = await store.markKeyInstalled(host.id)
            sendJson(res, 200, {
              ...statePayload(nextState ?? state),
              install: {
                added: installed.added,
                alreadyPresent: installed.alreadyPresent,
                fingerprint: installed.fingerprint,
              },
            })
            return
          }
          sendJson(res, 200, { ok: false, code: 'bad-request', message: 'Unknown action.' })
      } catch (error) {
        sendJson(res, 200, {
          ok: false,
          code: 'internal',
          message: error instanceof Error ? error.message : String(error),
        })
      }
      },
    }
    inner.effect(() => inner.webServer.register(route), `ssh-servers: POST ${API_PATH}`)
  })
}

/** Panel id exported for diagnostics; the browser half restates it. */
export const panelId = PANEL_ID
