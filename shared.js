/**
 * Constants shared by the two halves of the SSH servers bundle.
 *
 * The browser half cannot import this module (it is a plain bundle loaded by
 * the browser module table), so `client.js` restates the route, the panel id,
 * and the answer keys it reads. Keep the values in sync when editing either
 * file.
 */

/** Absolute pathname the Host registers for its JSON action endpoint. */
export const API_PATH = '/ssh-servers/api'

/** Panel id: the `sidebar.panellist` list id and the `main` key. */
export const PANEL_ID = 'ssh-servers'

/** Credential record address; `<scope>/<id>` where scope is this plugin. */
export const RECORD_KEY = 'ssh-servers/hosts'

/** Largest accepted request body: private keys are a few kilobytes. */
export const MAX_BODY_BYTES = 512 * 1024

/** Default per-command deadline. */
export const DEFAULT_TIMEOUT_MS = 120_000

/** Hard ceiling for a tool-requested deadline. */
export const MAX_TIMEOUT_MS = 900_000

/** Output kept per stream before the result is marked truncated. */
export const MAX_OUTPUT_BYTES = 256 * 1024

/** Actions the endpoint accepts. */
export const ACTIONS = [
  'list', 'save', 'delete', 'test',
  'group-add', 'group-rename', 'group-delete',
  'install-key',
  // Reports which local keys a local-key host would be offered, for the form.
  'probe-keys',
  // Client-half diagnostics: the bundle writes its own load/apply failures here.
  'client-log',
]
