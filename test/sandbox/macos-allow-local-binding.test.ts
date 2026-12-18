import { describe, it, expect } from 'bun:test'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { type AddressInfo, createServer, type Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'
import { isMacOS } from '../helpers/platform.js'

type WrapParams = Parameters<typeof wrapCommandWithSandboxMacOS>[0]

function runInSandbox(
  pythonCode: string,
  allowLocalBinding: boolean,
  allowLocalPorts?: number[],
  extra: Partial<WrapParams> = {},
): ReturnType<typeof spawnSync> {
  const command = `python3 -c "${pythonCode}"`
  const wrappedCommand = wrapCommandWithSandboxMacOS({
    command,
    needsNetworkRestriction: true,
    allowLocalBinding,
    allowLocalPorts,
    readConfig: undefined,
    writeConfig: undefined,
    ...extra,
  })

  return spawnSync(wrappedCommand, {
    shell: true,
    encoding: 'utf8',
    timeout: 10000,
  })
}

// Python one-liners for socket bind tests
// AF_INET bind
const bindIPv4 = (addr: string) =>
  `import socket; s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('${addr}', 0)); print('BOUND'); s.close()`

// AF_INET6 dual-stack bind (IPV6_V6ONLY=0, same as Java ServerSocketChannel.open())
const bindIPv6DualStack = (addr: string) =>
  `import socket; s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(('${addr}', 0)); print('BOUND'); s.close()`

// Outbound TCP connect to a public IP (Seatbelt check, not reachability — settimeout
// keeps the success path bounded; the deny path is an immediate EPERM at connect()).
const connectTCP = (addr: string, port: number) =>
  `import socket; s = socket.socket(); s.settimeout(3); s.connect(('${addr}', ${port})); print('CONNECTED')`

// Outbound UDP sendto a public IP (DNS-exfil shape, #88).
const sendUDP = (addr: string, port: number) =>
  `import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b'x', ('${addr}', ${port})); print('SENT')`

// Bind a loopback listener and connect to it from a sibling AF_INET socket
// in the same sandboxed process.
const loopbackIPC = `
import socket, threading
srv = socket.socket()
srv.bind(('127.0.0.1', 0)); srv.listen(1)
port = srv.getsockname()[1]
def serve():
    c, _ = srv.accept(); c.send(b'HI'); c.close()
threading.Thread(target=serve, daemon=True).start()
cli = socket.socket(); cli.settimeout(3)
cli.connect(('127.0.0.1', port))
print('IPC', cli.recv(2).decode())
`

// sendfile(2) of a regular file over a loopback connection between two
// sockets in the same sandboxed process (#860). Go's net/http uses it for
// file bodies. Seatbelt sees sendfile as network-outbound with no peer.
const sendfileLoopback = (family: 'AF_INET' | 'AF_INET6', addr: string) => `
import os, socket, threading
srv = socket.socket(socket.${family})
srv.bind(('${addr}', 0)); srv.listen(1)
port = srv.getsockname()[1]
def serve():
    c, _ = srv.accept(); c.recv(64); c.close()
threading.Thread(target=serve, daemon=True).start()
cli = socket.socket(socket.${family}); cli.settimeout(3)
cli.connect(('${addr}', port))
fd = os.open('/etc/hosts', os.O_RDONLY)
print('SENDFILE', os.sendfile(cli.fileno(), fd, 0, 16))
`

// sendfile over a connection to a listener outside the sandbox, as when the
// sandboxed process talks to the HTTP proxy port.
const sendfileTo = (port: number) => `
import os, socket
cli = socket.socket(); cli.settimeout(3)
cli.connect(('127.0.0.1', ${port}))
fd = os.open('/etc/hosts', os.O_RDONLY)
print('SENDFILE', os.sendfile(cli.fileno(), fd, 0, 16))
`

// connect() carries a peer. The no-peer allow must not open either one.
const connectTCP4 = (addr: string, port: number) =>
  `import socket; s = socket.socket(socket.AF_INET); s.settimeout(3); s.connect(('${addr}', ${port})); print('CONNECTED')`

const connectTCP6 = (addr: string, port: number) =>
  `import socket; s = socket.socket(socket.AF_INET6); s.settimeout(3); s.connect(('${addr}', ${port})); print('CONNECTED')`

// connect() to a Unix socket path, which has no IP peer either.
const connectUnix = (path: string) =>
  `import socket; s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect('${path}'); print('CONNECTED')`

/** Listens on a loopback TCP port outside the sandbox. */
async function listenTCP(): Promise<{ server: Server; port: number }> {
  const server = createServer(s => s.resume())
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return { server, port: (server.address() as { port: number }).port }
}

describe.if(isMacOS)('macOS Seatbelt sendfile (#860)', () => {
  it('should allow sendfile over IPv4 loopback with allowLocalBinding', () => {
    const result = runInSandbox(sendfileLoopback('AF_INET', '127.0.0.1'), true)

    expect(result.status).toBe(0)
    expect(result.stdout).toContain('SENDFILE 16')
  })

  it('should allow sendfile over IPv6 loopback with allowLocalBinding', () => {
    const result = runInSandbox(sendfileLoopback('AF_INET6', '::1'), true)

    expect(result.status).toBe(0)
    expect(result.stdout).toContain('SENDFILE 16')
  })

  it('should allow sendfile to the proxy port without allowLocalBinding', async () => {
    const { server, port } = await listenTCP()
    try {
      const result = runInSandbox(sendfileTo(port), false, undefined, {
        httpProxyPort: port,
      })

      expect(result.status).toBe(0)
      expect(result.stdout).toContain('SENDFILE 16')
    } finally {
      server.close()
    }
  })

  it('should still block outbound IPv4 to a non-loopback host', () => {
    const result = runInSandbox(connectTCP4('1.1.1.1', 443), true)

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('Operation not permitted')
  })

  it('should still block outbound IPv6 to a non-loopback host', () => {
    const result = runInSandbox(connectTCP6('2001:db8::1', 443), true)

    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('Operation not permitted')
  })

  it('should keep Unix sockets blocked unless they are allowed', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'srt-sendfile-'))
    const path = join(dir, 'a.sock')
    const server = createServer(s => s.resume())
    await new Promise<void>(resolve => server.listen(path, resolve))
    try {
      const blocked = runInSandbox(connectUnix(path), true)
      expect(blocked.status).not.toBe(0)
      expect(blocked.stderr).toContain('Operation not permitted')

      // Control: the same connect works once the path is allowed, so the
      // denial above is the profile and not a broken fixture.
      const allowed = runInSandbox(connectUnix(path), true, undefined, {
        allowUnixSockets: [dir],
      })
      expect(allowed.status).toBe(0)
      expect(allowed.stdout).toContain('CONNECTED')
    } finally {
      server.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe.if(isMacOS)('macOS Seatbelt allowLocalBinding', () => {
  describe('when allowLocalBinding is true', () => {
    it('should allow AF_INET bind to 127.0.0.1', () => {
      const result = runInSandbox(bindIPv4('127.0.0.1'), true)

      expect(result.status).toBe(0)
      expect(result.stdout).toContain('BOUND')
    })

    it('should allow AF_INET6 dual-stack bind to ::ffff:127.0.0.1', () => {
      // This is the case that breaks Java/Gradle: an IPv6 dual-stack socket
      // binding to 127.0.0.1, which the kernel represents as ::ffff:127.0.0.1
      const result = runInSandbox(bindIPv6DualStack('::ffff:127.0.0.1'), true)

      expect(result.status).toBe(0)
      expect(result.stdout).toContain('BOUND')
    })

    it('should allow AF_INET6 bind to ::1', () => {
      const result = runInSandbox(bindIPv6DualStack('::1'), true)

      expect(result.status).toBe(0)
      expect(result.stdout).toContain('BOUND')
    })

    it('should allow connect to a self-bound 127.0.0.1 listener', () => {
      const result = runInSandbox(loopbackIPC, true)

      expect(result.status).toBe(0)
      expect(result.stdout).toContain('IPC HI')
    })

    it('should still block outbound TCP to a non-loopback host (#225)', () => {
      const result = runInSandbox(connectTCP('1.1.1.1', 443), true)

      expect(result.status).not.toBe(0)
      expect(result.stderr).toContain('Operation not permitted')
    })

    it('should still block outbound UDP to a non-loopback host (#88)', () => {
      const result = runInSandbox(sendUDP('1.1.1.1', 53), true)

      expect(result.status).not.toBe(0)
      expect(result.stderr).toContain('Operation not permitted')
    })
  })

  describe('when allowLocalBinding is false', () => {
    it('should block AF_INET bind to 127.0.0.1', () => {
      const result = runInSandbox(bindIPv4('127.0.0.1'), false)

      expect(result.status).not.toBe(0)
    })

    it('should block AF_INET6 dual-stack bind to ::ffff:127.0.0.1', () => {
      const result = runInSandbox(bindIPv6DualStack('::ffff:127.0.0.1'), false)

      expect(result.status).not.toBe(0)
    })

    it('allowLocalPorts opens connecting to those ports alone', async () => {
      const server = createServer().listen(0, '127.0.0.1')
      await once(server, 'listening')
      const { port } = server.address() as AddressInfo
      const run = (code: string, ports: number[]) =>
        runInSandbox(code, false, ports)
      try {
        expect(run(connectTCP('127.0.0.1', port), [port]).stdout).toContain(
          'CONNECTED',
        )
        for (const result of [
          run(connectTCP('127.0.0.1', port), [port - 1]),
          run(connectTCP('1.1.1.1', 443), [443]),
          run(bindIPv4('127.0.0.1'), [port]),
        ]) {
          expect(result.stderr).toContain('Operation not permitted')
        }
      } finally {
        server.close()
      }
    })
  })
})
