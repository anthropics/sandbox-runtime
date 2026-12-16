/**
 * The network's allowRead / allowWrite / askRead / askWrite / denyRead /
 * denyWrite lists: rules on requests, written as the filesystem's are.
 */

import {
  matchesDomainPattern,
  splitDomainPatternPort,
} from './domain-pattern.js'
import { denyGlobRegex, globToRegex } from './glob-pattern.js'
import { canonicalizeHost } from './parent-proxy.js'
import type { RequestInfo } from './request-filter.js'
import { containsGlobChars, removeTrailingGlobSuffix } from './sandbox-utils.js'

export type NetworkGrant = string | { path: string | string[]; when?: unknown }
type Entry = Exclude<NetworkGrant, string> & {
  unless?: (string | { path?: string | string[]; when?: unknown })[]
  reason?: string
  yesLasts?: 'request' | 'session'
}
export type NetworkRestriction = string | Entry
export type NetworkRuleLists = {
  allowRead?: NetworkGrant[]
  allowWrite?: NetworkGrant[]
  askRead?: NetworkRestriction[]
  askWrite?: NetworkRestriction[]
  denyRead?: NetworkRestriction[]
  denyWrite?: NetworkRestriction[]
}
type Match = { paths?: RegExp[]; when?: unknown }

/** What an entry says of one host. No `paths` is every path. */
export type HostRule = Match &
  Pick<Entry, 'reason' | 'yesLasts'> & {
    only?: 'reads' | 'writes'
    unless: Match[]
  }
export type HostRules = {
  allow: HostRule[]
  ask: HostRule[]
  deny: HostRule[]
}

export type RuleVerdict =
  | { action: 'allow' | 'unlisted' }
  | { action: 'ask'; rules: HostRule[] }
  | { action: 'deny'; reason: string }

/**
 * What a yes would cover: everything at an `address`, a `tunnel` that can't
 * be read, a request that the host's allow rules leave `unlisted`, or one
 * `request`. `method` is the one the rules judged: a read that hides a write is a POST.
 */
export type RuleQuestion = { host: string; port: number; rules: HostRule[] } & (
  | { about: 'address' | 'tunnel' }
  | {
      about: 'unlisted' | 'request'
      request: Request
      method: string
      path: string
    }
)

export type RuleCallbacks = {
  /** `true` allows. A string refuses, with that reason. Without it, nothing asked is allowed. */
  ask?: (question: RuleQuestion) => true | string | Promise<true | string>
  /** Whether a `when` holds. It is only asked once the path matches, and a throw refuses the request. */
  holds?: (when: unknown, request: Request) => boolean | Promise<boolean>
}

export type NetworkRules = NetworkRuleLists & { ruleCallbacks?: RuleCallbacks }

const DENIED = 'a network rule denies this'
const ASKED = 'a network rule asks about this'

export function hostOfRulePath(path: string): string {
  return path.split('/', 1)[0]!
}

export function hasNetworkRules(lists: NetworkRuleLists): boolean {
  const { allowRead, allowWrite, askRead, askWrite, denyRead, denyWrite } =
    lists
  return [allowRead, allowWrite, askRead, askWrite, denyRead, denyWrite].some(
    list => list?.length,
  )
}

/** As for files: a glob that grants matches exactly, and all else covers what is under it. */
function pathRegex(path: string, grants: boolean): RegExp {
  const glob = removeTrailingGlobSuffix(path).replace(/\/$/, '')
  return new RegExp(
    !grants
      ? // Many servers route `/a.json` and `/a;b` as `/a`, and `a%2Fb` as one segment.
        globToRegex(glob).slice(0, -1).split('[^/]*').join('.*') + '([/.;].*)?$'
      : containsGlobChars(glob) && glob === path
        ? globToRegex(glob)
        : denyGlobRegex(glob),
    'is',
  )
}

/** A host that restricts takes `*` anywhere. With no `port`, an entry that names one still restricts, and grants nothing. */
export function rulesOnHost(
  lists: NetworkRuleLists,
  host: string,
  port: number | undefined,
): HostRules {
  const canonical = canonicalizeHost(host) ?? host
  const pathsOn = (patterns: string | string[], grants: boolean): Match[] => {
    const paths = [patterns].flat().flatMap(pattern => {
      const named = hostOfRulePath(pattern)
      const entry = splitDomainPatternPort(named)
      return (entry.port === undefined ||
        entry.port === port ||
        (port === undefined && !grants)) &&
        (grants || !entry.hostPattern.includes('*')
          ? matchesDomainPattern(canonical, entry.hostPattern)
          : new RegExp(globToRegex(entry.hostPattern), 'i').test(canonical))
        ? pattern.slice(named.length)
        : []
    })
    if (paths.length === 0) return []
    if (paths.includes('')) return [{}]
    return [{ paths: paths.map(path => pathRegex(decoded(path), grants)) }]
  }
  const on = (
    list: NetworkRestriction[] | undefined,
    grants: boolean,
    only?: HostRule['only'],
  ): HostRule[] =>
    (list ?? []).flatMap(each => {
      const {
        path,
        unless = [],
        ...rule
      } = typeof each === 'string' ? { path: each } : each
      return pathsOn(path, grants).map(paths => ({
        ...rule,
        ...paths,
        only,
        unless: unless.flatMap(left =>
          typeof left === 'string'
            ? pathsOn(left, true)
            : (left.path ? pathsOn(left.path, true) : [{}]).map(match => ({
                ...match,
                when: left.when,
              })),
        ),
      }))
    })
  // A write gets an answer, so it reads too.
  return {
    allow: [
      ...on(lists.allowRead, true, 'reads'),
      ...on(lists.allowWrite, true),
    ],
    ask: [...on(lists.askRead, false), ...on(lists.askWrite, false, 'writes')],
    deny: [
      ...on(lists.denyRead, false),
      ...on(lists.denyWrite, false, 'writes'),
    ],
  }
}

export function isForWholeHost(rule: HostRule): boolean {
  return (
    rule.only === undefined &&
    rule.paths === undefined &&
    rule.when === undefined &&
    rule.unless.length === 0
  )
}

/** Whether the host alone doesn't settle what may be sent to it. */
export function mustBeRead({ allow, ask, deny }: HostRules): boolean {
  return (
    ![...ask, ...deny].every(isForWholeHost) ||
    (allow.length > 0 && !allow.some(isForWholeHost))
  )
}

/** Decoded, so that `/%61` and `//a` are `/a`. What can't be decoded gets a NUL. */
function decoded(path: string): string {
  return path
    .split('/')
    .map(segment => {
      try {
        return decodeURIComponent(segment)
      } catch {
        return `\0${segment}`
      }
    })
    .join('/')
    .replace(/\/{2,}/g, '/')
}

function isRead(method: string): boolean {
  return method === 'GET' || method === 'HEAD'
}

function covers(
  { paths, only }: Match & Pick<HostRule, 'only'>,
  method: string,
  path: string,
): boolean {
  return (
    only !== (isRead(method) ? 'writes' : 'reads') &&
    paths?.some(each => each.test(path)) !== false
  )
}

/** What the rules make of a request, past what they say of its whole host. A deny beats an ask, and an ask beats an allow. */
export function verdictOnRequest(
  rules: HostRules,
  method: string,
  url: URL,
  holds: (when: unknown) => boolean,
): RuleVerdict {
  const path = decoded(url.pathname)
  const matches = (match: Match): boolean =>
    covers(match, method, path) &&
    (match.when === undefined || holds(match.when))
  const applying = (list: HostRule[]): HostRule[] =>
    list.filter(rule => matches(rule) && !rule.unless.some(matches))
  try {
    const deny = applying(rules.deny)
    const ask = applying(rules.ask.filter(rule => !isForWholeHost(rule)))
    const allow = applying(rules.allow)
    if (deny[0]) return { action: 'deny', reason: deny[0].reason ?? DENIED }
    if (ask[0]) return { action: 'ask', rules: ask }
    return {
      action: allow[0] || rules.allow.length === 0 ? 'allow' : 'unlisted',
    }
  } catch {
    return { action: 'deny', reason: "a network rule's condition failed" }
  }
}

async function refusalUnlessYes(
  network: NetworkRules,
  question: RuleQuestion,
): Promise<string | undefined> {
  const answer: unknown = await network.ruleCallbacks?.ask?.(question)
  if (answer === true) return undefined
  return typeof answer === 'string'
    ? answer
    : question.about === 'unlisted'
      ? 'request is not on the allow list'
      : (question.rules[0]?.reason ?? ASKED)
}

async function refusalOfHost(
  network: NetworkRules,
  { ask, deny }: HostRules,
  host: string,
  port: number,
): Promise<string | undefined> {
  const denied = deny.find(isForWholeHost)
  if (denied) return denied.reason ?? DENIED
  const rules = ask.filter(isForWholeHost)
  return (
    rules[0] &&
    refusalUnlessYes(network, { about: 'address', host, port, rules })
  )
}

/**
 * What the rules make of a connection: a refusal, `true` where they let it
 * in, and `undefined` where they leave it to the domain lists. `sight` is
 * whether its requests will be `read`, can't be as the proxy is set up
 * (`unread`), or are hidden by the client's own `tunnel`.
 */
export async function judgeConnection(
  network: NetworkRules,
  host: string,
  port: number,
  sight: 'read' | 'unread' | 'tunnel',
): Promise<string | true | undefined> {
  const rules = rulesOnHost(network, host, port)
  const isHidden = sight !== 'read' && mustBeRead(rules)
  if (sight === 'unread' && isHidden) {
    return 'a network rule has to read requests to this host, which needs network.tlsTerminate from the start, with this host left out of excludeDomains'
  }
  if (isHidden && rules.deny.length > 0 && !rules.deny.some(isForWholeHost)) {
    return 'a network rule has to read requests to this host, and this connection hides them'
  }
  const refusal =
    (await refusalOfHost(network, rules, host, port)) ??
    (isHidden
      ? await refusalUnlessYes(network, {
          about: 'tunnel',
          host,
          port,
          rules: rules.ask,
        })
      : undefined)
  return (
    refusal ??
    (rules.allow.length > 0 || rules.ask.some(isForWholeHost) || undefined)
  )
}

/** A GET can carry a body, or name another method. */
function hidesWrite(headers: Headers): boolean {
  return (
    Number(headers.get('content-length')) !== 0 ||
    [...headers.keys()].some(name =>
      /^(transfer-encoding|x.(http.)?method(.override)?)$/.test(name),
    )
  )
}

/** What the rules refuse a request with, if they do. */
export async function refusalOfRequest(
  network: NetworkRules,
  request: Request,
  info?: RequestInfo,
): Promise<string | undefined> {
  const url = new URL(request.url)
  const host = canonicalizeHost(url.hostname) ?? url.hostname
  const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80))
  const rules = rulesOnHost(network, host, port)
  // Again, as the rules or a yes may have changed since the connection opened.
  const refusal = await refusalOfHost(network, rules, host, port)
  if (refusal !== undefined || !mustBeRead(rules)) return refusal
  const path = decoded(url.pathname)
  if (
    info?.requestTargetIsAmbiguous ||
    /(^|\/)\.\.?([/;]|$)|;.*\/|\\|%2[ef]|%5c|\p{Cc}/isu.test(path)
  ) {
    return "a server can read this path in more than one way; send it with no dot segments, backslashes, doubled leading slashes, control characters, escapes that aren't UTF-8 or `;` ahead of a slash"
  }
  const method =
    isRead(request.method) && hidesWrite(request.headers)
      ? 'POST'
      : request.method
  const held = new Map<unknown, boolean | undefined>()
  for (const rule of Object.values(rules).flat()) {
    if (!covers(rule, method, path)) continue
    for (const match of [rule, ...rule.unless]) {
      if (match.when !== undefined && covers(match, method, path)) {
        held.set(
          match.when,
          await Promise.resolve()
            .then(() => network.ruleCallbacks?.holds?.(match.when, request))
            .catch(() => undefined),
        )
      }
    }
  }
  const verdict = verdictOnRequest(rules, method, url, when => {
    const answer = held.get(when)
    if (typeof answer !== 'boolean') throw new Error('no answer')
    return answer
  })
  if (verdict.action === 'allow') return undefined
  if (verdict.action === 'deny') return verdict.reason
  const asked = { host, port, request, method, path }
  return refusalUnlessYes(
    network,
    verdict.action === 'ask'
      ? { ...asked, about: 'request', rules: verdict.rules }
      : { ...asked, about: 'unlisted', rules: [] },
  )
}
