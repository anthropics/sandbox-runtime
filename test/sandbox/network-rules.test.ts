import { afterEach, describe, expect, it } from 'bun:test'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { connect, type AddressInfo } from 'node:net'
import {
  judgeConnection,
  refusalOfRequest,
  type NetworkRuleLists,
  type RuleQuestion,
} from '../../src/sandbox/network-rules.js'
import {
  NetworkConfigSchema,
  type NetworkConfig,
} from '../../src/sandbox/sandbox-config.js'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { SERVES_EMITTED_CONNECTIONS } from '../helpers/emitted-connections.js'

const LISTS: NetworkRuleLists = {
  allowRead: ['docs.invalid'],
  allowWrite: ['git.invalid', '*.git.invalid', 'up.invalid/in/*'],
  askRead: ['git.invalid:22', 'git.invalid/private', 'git.invalid/a%20b'],
  askWrite: [
    'api.git.invalid/pastes*',
    {
      path: 'git.invalid/**/push',
      unless: ['git.invalid/acme', 'other.invalid/me', { when: 'no' }],
    },
  ],
  denyRead: [
    'denied.git.invalid',
    '*-app.git.invalid',
    { path: 'api.git.invalid', when: 'no' },
    { path: 'odd.git.invalid', when: 'throw' },
  ],
  denyWrite: [
    { path: 'git.invalid/frozen/**', reason: 'frozen' },
    'git.invalid/projects/*/commits',
  ],
}

function asking(answer: true | string = 'no') {
  const asked: string[] = []
  const ask = (question: RuleQuestion) => {
    asked.push(question.about)
    return answer
  }
  const holds = (when: unknown) => {
    if (when === 'throw') throw new Error('broken')
    return when === 'yes'
  }
  return { asked, network: { ...LISTS, ruleCallbacks: { ask, holds } } }
}

describe('network rules', () => {
  it.each([
    ['GET docs.invalid/a', 'allowed'],
    ['HEAD docs.invalid/a', 'allowed'],
    ['POST docs.invalid/a', 'unlisted'],
    ['PUT up.invalid/in/a', 'allowed'],
    ['PUT up.invalid/in/a/b', 'unlisted'],
    ['POST git.invalid/acme/a/push', 'allowed'],
    ['POST git.invalid/ACME/a/push', 'allowed'],
    ['POST git.invalid/acme2/a/push', 'request'],
    ['POST git.invalid/me/acme/push', 'request'],
    ['POST git.invalid/me/push/a', 'request'],
    ['POST git.invalid/push', 'request'],
    ['POST git.invalid./me/push', 'request'],
    ['GET git.invalid/me/push', 'allowed'],
    ['POST git.invalid/me/a%2F..%2F..%2Facme/push', 'refused'],
    ['POST git.invalid/acme/a%ff%2F..%2F..%2Fme/push', 'refused'],
    ['POST git.invalid/acme/..;/me/push', 'refused'],
    ['POST git.invalid/me;x/push', 'refused'],
    ['POST git.invalid/me/push%00', 'refused'],
    ['POST git.invalid/me%c0%afpush', 'refused'],
    ['POST git.invalid/projects/a%2Fb/commits', 'refused'],
    ['GET git.invalid/private', 'request'],
    ['GET git.invalid/private.json', 'request'],
    ['GET git.invalid/a%20b', 'request'],
    ['POST git.invalid/private/a', 'request'],
    ['GET git.invalid/privateer', 'allowed'],
    ['GET git.invalid/frozen', 'allowed'],
    ['PUT git.invalid/frozen', 'refused'],
    ['PUT git.invalid/frozen/a/b', 'refused'],
    ['POST api.git.invalid/pastes/a', 'request'],
    ['POST api.git.invalid/PASTES.json', 'request'],
    ['POST api.git.invalid/%70astes', 'request'],
    ['POST api.git.invalid//pastes', 'request'],
    ['POST api.git.invalid/pastes%0A', 'refused'],
    ['POST api.git.invalid/repos', 'allowed'],
    ['GET git.invalid:22/', 'address'],
    ['GET denied.git.invalid/', 'refused'],
    ['GET my-app.git.invalid/', 'refused'],
    ['GET odd.git.invalid/', 'refused'],
    ['POST other.invalid/', 'allowed'],
  ])('%s: %s', async (words, expected) => {
    const [method, address] = words.split(' ')
    const { asked, network } = asking()
    const request = new Request(`https://${address}`, { method })

    const refusal = await refusalOfRequest(network, request)

    expect(refusal === undefined ? 'allowed' : (asked[0] ?? 'refused')).toBe(
      expected,
    )
  })

  it.each([
    ['content-length', '1'],
    ['transfer-encoding', 'chunked'],
    ['x-http-method-override', 'PUT'],
  ])('a GET with %s is a write', async (name, value) => {
    const headers = { [name]: value }
    expect(
      await refusalOfRequest(
        LISTS,
        new Request('https://docs.invalid/', { headers }),
      ),
    ).toBeString()
  })

  it.each([
    ['GET', '0', 'GET'],
    ['GET', '1', 'POST'],
    ['PUT', '1', 'PUT'],
  ])('asks about a %s of length %s as a %s', async (method, length, judged) => {
    const asked: string[] = []
    const ask = (question: RuleQuestion) => {
      if ('method' in question) asked.push(question.method)
      return 'no'
    }
    await refusalOfRequest(
      { askRead: ['a.invalid/b'], ruleCallbacks: { ask } },
      new Request('https://a.invalid/b', {
        method,
        headers: { 'content-length': length },
      }),
    )

    expect(asked).toEqual([judged])
  })

  it('refuses what is asked, and a condition, with no callbacks', async () => {
    for (const url of ['git.invalid/private', 'api.git.invalid/']) {
      expect(
        await refusalOfRequest(LISTS, new Request(`https://${url}`)),
      ).toBeString()
    }
  })

  it('refuses an ambiguous target only where a rule reads paths', async () => {
    const info = { requestTargetIsAmbiguous: true }
    const of = (host: string) =>
      refusalOfRequest(LISTS, new Request(`https://${host}/`), info)

    expect(await of('git.invalid')).toBeString()
    expect(await of('other.invalid')).toBeUndefined()
  })

  it.each([
    ['docs.invalid', 443, 'read', [true, true], []],
    ['docs.invalid', 443, 'unread', ['refused', 'refused'], []],
    ['docs.invalid', 443, 'tunnel', ['refused', true], ['tunnel']],
    ['lfs.git.invalid', 443, 'unread', [true, true], []],
    ['lfs.git.invalid', 443, 'tunnel', [true, true], []],
    ['api.git.invalid', 443, 'tunnel', ['refused', 'refused'], []],
    ['git.invalid', 22, 'read', ['refused', true], ['address']],
    ['git.invalid', 22, 'tunnel', ['refused', 'refused'], []],
    ['denied.git.invalid', 443, 'read', ['refused', 'refused'], []],
    ['other.invalid', 443, 'tunnel', [undefined, undefined], []],
  ] as const)(
    'a connection to %s:%p, %s, after a no and after a yes',
    async (host, port, sight, expected, about) => {
      const [no, yes] = [asking(), asking(true)]
      const answers = [
        await judgeConnection(no.network, host, port, sight),
        await judgeConnection(yes.network, host, port, sight),
      ]

      expect(
        answers.map(each => (typeof each === 'string' ? 'refused' : each)),
      ).toEqual([...expected])
      expect(no.asked).toEqual([...about])
    },
  )

  it.each([
    [{ allowWrite: ['*'] }, false],
    [{ allowWrite: ['*-a.b.invalid'] }, false],
    [{ allowWrite: ['https://a.invalid/a'] }, false],
    [{ allowRead: [{ path: 'a.invalid', unless: [] }] }, false],
    [{ denyWrite: [{ path: 'a.invalid', typo: 1 }] }, false],
    [{ denyWrite: [{ path: '*', unless: ['*'] }] }, false],
    [{ denyWrite: ['*', '*:22', '[::1]/a'] }, true],
    [LISTS, true],
  ])('the schema takes %j: %p', (lists, expected) => {
    expect(
      NetworkConfigSchema.safeParse({
        allowedDomains: [],
        deniedDomains: [],
        ...lists,
      }).success,
    ).toBe(expected)
  })
})

describe.if(SERVES_EMITTED_CONNECTIONS)('network rules in the proxy', () => {
  afterEach(() => SandboxManager.reset())

  /** The status of a plain request, or what comes back through a CONNECT that carries one. */
  async function statuses(
    atStart: Partial<NetworkConfig>,
    later = atStart,
  ): Promise<string[]> {
    const origin = createServer((_, res) => res.end()).listen(0, '127.0.0.1')
    await once(origin, 'listening')
    const authority = `127.0.0.1:${(origin.address() as AddressInfo).port}`
    const configOf = (network: Partial<NetworkConfig>) => ({
      network: { allowedDomains: [], deniedDomains: [], ...network },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })
    await SandboxManager.initialize(configOf(atStart))
    SandboxManager.updateConfig(configOf(later))
    const login = Buffer.from(`srt:${SandboxManager.getProxyAuthToken()}`)
    const tail = ` HTTP/1.1\r\nHost: ${authority}\r\nProxy-Authorization: Basic ${login.toString('base64')}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`
    const send = async (...parts: string[]): Promise<string> => {
      const socket = connect(SandboxManager.getProxyPort()!, '127.0.0.1')
      socket.on('error', () => {})
      let last = ''
      for (const part of parts) {
        socket.write(part + tail)
        last = await new Promise<string>(resolve => {
          socket.once('data', data => resolve(String(data)))
          socket.once('close', () => resolve(''))
        })
      }
      socket.destroy()
      return last.split(' ')[1] ?? 'closed'
    }
    try {
      return [
        await send(`GET http://${authority}/`),
        await send(`POST http://${authority}/`),
        await send(`CONNECT ${authority}`, 'POST /'),
      ]
    } finally {
      origin.close()
    }
  }

  const READS = { allowRead: ['127.0.0.1'], strictAllowlist: true }

  it('holds a host to reads', async () => {
    expect(await statuses({ ...READS, tlsTerminate: {} })).toEqual([
      '200',
      '403',
      'closed',
    ])
  })

  it('asks, also after updateConfig', async () => {
    const ruleCallbacks = { ask: () => true as const }
    expect(
      await statuses({ ...READS, tlsTerminate: {}, ruleCallbacks }),
    ).toEqual(['200', '200', '200'])
  })

  it.each([
    [READS, READS],
    [{ ...READS, tlsTerminate: { excludeDomains: ['127.0.0.1'] } }, undefined],
    [{ tlsTerminate: {} }, { ...READS, tlsTerminate: {} }],
  ])("refuses a host that it can't read, case %#", async (atStart, later) => {
    const allowed = { allowedDomains: ['127.0.0.1'] }
    expect(
      await statuses(
        { ...atStart, ...allowed },
        { ...(later ?? atStart), ...allowed },
      ),
    ).toEqual(['403', '403', 'closed'])
  })

  it('lets filterRequest refuse first', async () => {
    const { asked, network } = asking(true)
    await statuses({
      allowWrite: ['127.0.0.1'],
      askWrite: ['127.0.0.1/'],
      tlsTerminate: {},
      filterRequest: async () => ({ action: 'deny' }),
      ruleCallbacks: network.ruleCallbacks,
    })
    expect(asked).toEqual(['tunnel'])
  })
})
