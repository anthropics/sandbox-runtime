import { writeFileSync } from 'node:fs'
import { join } from 'node:path'

/**
 * For Node before 22.21 and 24.5, which has no NODE_USE_ENV_PROXY for fetch,
 * http and https. It does what that setting does: the default clients reach
 * every host outside NO_PROXY through a CONNECT to the proxy.
 */
const PRELOAD = String.raw`'use strict'
const proxyUrl = process.env.HTTPS_PROXY
if (
  proxyUrl &&
  process.env.NODE_USE_ENV_PROXY === '1' &&
  !process.versions.bun &&
  !process.allowedNodeEnvironmentFlags.has('--use-env-proxy')
) try {
  const http = require('http')
  const https = require('https')
  const net = require('net')
  const tls = require('tls')
  const proxy = new URL(proxyUrl)
  const names = []
  const ranges = new net.BlockList()
  for (const entry of (process.env.NO_PROXY || '').split(',')) {
    const [name, bits] = entry.trim().toLowerCase().split('/')
    if (bits && net.isIP(name)) ranges.addSubnet(name, +bits, 'ipv' + net.isIP(name))
    else if (name) names.push(name.replace(/^\*?\./, ''))
  }

  const bare = host => host.replace(/^\[|\]$/g, '').toLowerCase()
  const isDirect = host =>
    names.some(name => name === '*' || host === name || host.endsWith('.' + name)) ||
    (net.isIP(host) > 0 && ranges.check(host, 'ipv' + net.isIP(host)))

  function tunnel(host, port, done) {
    const target = (net.isIPv6(host) ? '[' + host + ']' : host) + ':' + port
    const login = decodeURIComponent(proxy.username) + ':' + decodeURIComponent(proxy.password)
    http
      .request({
        agent: false,
        autoSelectFamily: true,
        host: proxy.hostname,
        port: proxy.port,
        method: 'CONNECT',
        path: target,
        headers: {
          host: target,
          ...(proxy.username && {
            'proxy-authorization': 'Basic ' + Buffer.from(login).toString('base64'),
          }),
        },
      })
      .once('connect', (response, socket, head) => {
        if (response.statusCode === 200) {
          socket.unshift(head)
          return done(null, socket)
        }
        socket.destroy()
        done(new Error('Proxy answered ' + response.statusCode + ' for ' + target))
      })
      .once('error', done)
      .end()
  }

  for (const agent of [http.globalAgent, https.globalAgent]) {
    const connect = agent.createConnection
    agent.createConnection = function (options, done) {
      const host = bare(options.host)
      if (options.socketPath || options.socket || isDirect(host)) {
        return connect.call(this, options, done)
      }
      tunnel(host, options.port, (error, socket) =>
        error || agent === http.globalAgent
          ? done(error, socket)
          : done(null, connect.call(this, { ...options, socket })),
      )
    }
  }

  // Reading Response loads Node's own undici, which then names its dispatcher here.
  const key = Symbol.for('undici.globalDispatcher.1')
  const direct = globalThis.Response && globalThis[key]
  // From 24.0 fetch alone has the setting.
  if (direct && direct.constructor.name !== 'EnvHttpProxyAgent') {
    const proxied = new direct.constructor({
      connect({ hostname, port, protocol, servername }, done) {
        const host = bare(hostname)
        const isTls = protocol === 'https:'
        tunnel(host, port || (isTls ? 443 : 80), (error, socket) => {
          if (error || !isTls) return done(error, socket)
          const secure = tls.connect(
            {
              socket,
              host,
              servername: servername || (net.isIP(host) ? undefined : host),
              ALPNProtocols: ['http/1.1'],
            },
            () => done(null, secure.off('error', done)),
          )
          secure.once('error', done)
        })
      },
    })
    const dispatch = proxied.dispatch
    proxied.dispatch = (options, handler) =>
      isDirect(bare(new URL(options.origin).hostname))
        ? direct.dispatch(options, handler)
        : dispatch.call(proxied, options, handler)
    globalThis[key] = proxied
  }
} catch {
  // Proxy variables that don't parse, or a Node too old for this, must not stop the program.
}
`

/** Puts the preload in `folder` and returns its path. */
export function writeNodeProxyPreload(folder: string): string {
  const file = join(folder, '.node-proxy.cjs')
  try {
    // 'wx' follows no link that a command put there.
    writeFileSync(file, PRELOAD, { flag: 'wx' })
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
  }
  return file
}
