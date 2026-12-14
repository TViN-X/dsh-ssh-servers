/**
 * Connection routing for the SSH servers bundle.
 *
 * A host may name another configured host as its jump server (`jumpHostId`).
 * That jump server may name one of its own, so a route is resolved one hop at
 * a time until a host is reached that connects directly. The first host of the
 * resulting route is opened over TCP; every later hop is reached through an
 * SSH `direct-tcpip` channel from the previous one, which is what lets a
 * server that is unreachable from this machine be reached through a VPS.
 *
 * This module is pure (no `ssh2` import) so the store can validate a saved
 * route and the transport can execute one with the same rules.
 */

/** Most hops accepted between this machine and the target server. */
export const MAX_JUMP_DEPTH = 3

/**
 * Build one failure result.
 * @param code - stable machine code.
 * @param message - English explanation.
 * @returns the failure.
 */
function failure(code, message) {
  return { ok: false, code, message }
}

/**
 * Resolve the connection route of one host.
 * The returned route starts at the host opened directly and ends at `target`.
 * @param target - host to reach.
 * @param hosts - every configured host.
 * @returns `{ ok: true, route }` or a failure naming the broken link.
 */
export function resolveRoute(target, hosts) {
  const route = [target]
  const seen = new Set([target.id])
  let cursor = target
  for (let depth = 0; ; depth += 1) {
    const jumpId = typeof cursor.jumpHostId === 'string' ? cursor.jumpHostId : ''
    if (jumpId === '') break
    if (depth >= MAX_JUMP_DEPTH) {
      return failure(
        'jump-too-deep',
        `At most ${MAX_JUMP_DEPTH} jump servers may chain from "${target.label}".`,
      )
    }
    const jump = hosts.find(entry => entry.id === jumpId)
    if (jump === undefined) {
      return failure('jump-missing', `The jump server of "${cursor.label}" is no longer configured.`)
    }
    if (seen.has(jump.id)) {
      return failure('jump-cycle', `The jump chain of "${target.label}" loops back to "${jump.label}".`)
    }
    seen.add(jump.id)
    route.unshift(jump)
    cursor = jump
  }
  return { ok: true, route }
}

/**
 * Describe a route for the panel and for tool listings.
 * @param route - resolved route, outermost host first.
 * @returns the labels joined from entry to target.
 */
export function routeLabels(route) {
  return route.map(host => host.label)
}
