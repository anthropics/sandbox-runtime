import { describe, expect, test } from 'bun:test'
import type { Socket } from 'node:net'
import { Duplex } from 'node:stream'
import { holdWriteErrorUntilRead } from '../../src/sandbox/parent-tunnel.js'

function errno(code: string, syscall: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`${syscall} ${code}`), { code, syscall })
}

function closed(tunnel: Socket): Promise<void> {
  return new Promise(resolve => {
    tunnel.once('close', () => resolve())
  })
}

/** A Duplex shaped like a Socket whose writes fail as the test directs. */
function makeTunnel(
  onWrite: (
    tunnel: Duplex,
    chunk: Buffer,
    done: (err?: Error | null) => void,
  ) => void,
  onWritev?: (
    tunnel: Duplex,
    chunks: Array<{ chunk: Buffer; encoding: BufferEncoding }>,
    done: (err?: Error | null) => void,
  ) => void,
): Socket {
  const tunnel = new Duplex({
    read() {},
    write(chunk: Buffer, _encoding, done) {
      onWrite(this, chunk, done)
    },
    ...(onWritev
      ? {
          writev(chunks, done) {
            onWritev(
              this,
              chunks as Array<{ chunk: Buffer; encoding: BufferEncoding }>,
              done,
            )
          },
        }
      : {}),
  })
  return tunnel as unknown as Socket
}

describe('holdWriteErrorUntilRead', () => {
  test('holds a write error even when the runtime also calls destroy(err)', async () => {
    const epipe = errno('EPIPE', 'write')
    // Mirrors Bun 1.4.4 failWriteWith on plain TCP: invokes the write callback
    // and then destroys the socket immediately if the callback did not.
    const tunnel = makeTunnel((self, _chunk, done) => {
      done(epipe)
      if (!self.destroyed) self.destroy(epipe)
    })
    holdWriteErrorUntilRead(tunnel)

    const events: string[] = []
    tunnel.on('data', (chunk: Buffer) =>
      events.push(`data:${chunk.toString()}`),
    )
    tunnel.on('end', () => events.push('end'))
    tunnel.on('error', (err: NodeJS.ErrnoException) =>
      events.push(`error:${err.code}`),
    )

    tunnel.write(Buffer.from('upload'))
    expect(tunnel.destroyed).toBe(false)

    tunnel.push(Buffer.from('HTTP/1.1 413'))
    tunnel.push(null)
    await closed(tunnel)

    expect(events).toEqual(['data:HTTP/1.1 413', 'end', 'error:EPIPE'])
  })

  test('holds a native write error delivered straight to destroy(err)', async () => {
    const epipe = errno('EPIPE', 'write')
    const tunnel = makeTunnel((_self, _chunk, done) => done())
    holdWriteErrorUntilRead(tunnel)

    const events: string[] = []
    tunnel.on('data', (chunk: Buffer) =>
      events.push(`data:${chunk.toString()}`),
    )
    tunnel.on('end', () => events.push('end'))
    tunnel.on('error', (err: NodeJS.ErrnoException) =>
      events.push(`error:${err.code}`),
    )

    tunnel.destroy(epipe)
    expect(tunnel.destroyed).toBe(false)

    tunnel.push(Buffer.from('HTTP/1.1 413'))
    tunnel.push(null)
    await closed(tunnel)

    expect(events).toEqual(['data:HTTP/1.1 413', 'end', 'error:EPIPE'])
  })

  test('completes an in-flight write callback when destroy(err) arrives before it settles', async () => {
    const epipe = errno('EPIPE', 'write')
    let deferredDone: ((err?: Error | null) => void) | undefined
    const tunnel = makeTunnel((_self, _chunk, done) => {
      deferredDone = done
    })
    holdWriteErrorUntilRead(tunnel)

    const events: string[] = []
    const writeErrors: Array<string | null> = []
    tunnel.on('data', (chunk: Buffer) =>
      events.push(`data:${chunk.toString()}`),
    )
    tunnel.on('end', () => events.push('end'))
    tunnel.on('error', (err: NodeJS.ErrnoException) =>
      events.push(`error:${err.code}`),
    )

    tunnel.write(Buffer.from('upload'), err => {
      writeErrors.push((err as NodeJS.ErrnoException | null)?.code ?? null)
    })
    tunnel.destroy(epipe)
    expect(tunnel.destroyed).toBe(false)
    expect(writeErrors).toEqual([])

    tunnel.push(Buffer.from('HTTP/1.1 413'))
    tunnel.push(null)
    await closed(tunnel)

    // A belated callback from the underlying transport must not fire twice.
    deferredDone?.(epipe)

    expect(events).toEqual(['data:HTTP/1.1 413', 'end', 'error:EPIPE'])
    expect(writeErrors).toEqual(['EPIPE'])
  })

  test('completes an in-flight write callback when it fails after destroy(err) is already held', async () => {
    const epipe = errno('EPIPE', 'write')
    let deferredDone: ((err?: Error | null) => void) | undefined
    const tunnel = makeTunnel((_self, _chunk, done) => {
      deferredDone = done
    })
    holdWriteErrorUntilRead(tunnel)

    const events: string[] = []
    const writeErrors: Array<string | null> = []
    tunnel.on('data', (chunk: Buffer) =>
      events.push(`data:${chunk.toString()}`),
    )
    tunnel.on('end', () => events.push('end'))
    tunnel.on('error', (err: NodeJS.ErrnoException) =>
      events.push(`error:${err.code}`),
    )

    tunnel.write(Buffer.from('upload'), err => {
      writeErrors.push((err as NodeJS.ErrnoException | null)?.code ?? null)
    })
    tunnel.destroy(epipe)
    deferredDone?.(epipe)
    expect(tunnel.destroyed).toBe(false)
    expect(writeErrors).toEqual([])

    tunnel.push(Buffer.from('HTTP/1.1 413'))
    tunnel.push(null)
    await closed(tunnel)

    expect(events).toEqual(['data:HTTP/1.1 413', 'end', 'error:EPIPE'])
    expect(writeErrors).toEqual(['EPIPE'])
  })

  test('completes writes queued after a write-error destroy is already held', async () => {
    const epipe = errno('EPIPE', 'write')
    let writeCalls = 0
    const tunnel = makeTunnel((_self, _chunk, done) => {
      writeCalls += 1
      done()
    })
    holdWriteErrorUntilRead(tunnel)

    const events: string[] = []
    const writeErrors: Array<string | null> = []
    tunnel.on('data', (chunk: Buffer) =>
      events.push(`data:${chunk.toString()}`),
    )
    tunnel.on('end', () => events.push('end'))
    tunnel.on('error', (err: NodeJS.ErrnoException) =>
      events.push(`error:${err.code}`),
    )

    tunnel.destroy(epipe)
    expect(tunnel.destroyed).toBe(false)

    tunnel.write(Buffer.from('after-error-1'), err => {
      writeErrors.push((err as NodeJS.ErrnoException | null)?.code ?? null)
    })
    tunnel.write(Buffer.from('after-error-2'), err => {
      writeErrors.push((err as NodeJS.ErrnoException | null)?.code ?? null)
    })
    expect(writeCalls).toBe(0)

    tunnel.push(Buffer.from('HTTP/1.1 413'))
    tunnel.push(null)
    await closed(tunnel)

    expect(events).toEqual(['data:HTTP/1.1 413', 'end', 'error:EPIPE'])
    expect(writeErrors).toEqual(['EPIPE', 'EPIPE'])
  })

  test('holds a coalesced writev failure until the reply is read', async () => {
    const epipe = errno('EPIPE', 'write')
    let usedWritev = false
    const tunnel = makeTunnel(
      (_self, _chunk, done) => done(epipe),
      (_self, _chunks, done) => {
        usedWritev = true
        done(epipe)
      },
    )
    holdWriteErrorUntilRead(tunnel)

    const events: string[] = []
    tunnel.on('data', (chunk: Buffer) =>
      events.push(`data:${chunk.toString()}`),
    )
    tunnel.on('end', () => events.push('end'))
    tunnel.on('error', (err: NodeJS.ErrnoException) =>
      events.push(`error:${err.code}`),
    )

    tunnel.cork()
    tunnel.write(Buffer.from('part-1'))
    tunnel.write(Buffer.from('part-2'))
    tunnel.uncork()
    expect(usedWritev).toBe(false)
    expect(tunnel.destroyed).toBe(false)

    tunnel.push(Buffer.from('HTTP/1.1 413'))
    tunnel.push(null)
    await closed(tunnel)

    expect(events).toEqual(['data:HTTP/1.1 413', 'end', 'error:EPIPE'])
  })

  test('does not hold read errors or a clean destroy', async () => {
    const epipe = errno('EPIPE', 'write')
    const reset = errno('ECONNRESET', 'read')

    const t1 = makeTunnel((_self, _chunk, done) => done(epipe))
    holdWriteErrorUntilRead(t1)
    const errors: string[] = []
    const t1WriteErrors: Array<string | null> = []
    t1.on('error', (err: NodeJS.ErrnoException) => errors.push(err.code ?? ''))
    t1.write(Buffer.from('upload'), err => {
      t1WriteErrors.push((err as NodeJS.ErrnoException | null)?.code ?? null)
    })
    expect(t1.destroyed).toBe(false)
    t1.destroy(reset)
    expect(t1.destroyed).toBe(true)
    await closed(t1)
    expect(errors).toEqual(['ECONNRESET'])
    expect(t1WriteErrors).toEqual(['ECONNRESET'])

    const t2 = makeTunnel((_self, _chunk, done) => done(epipe))
    holdWriteErrorUntilRead(t2)
    const t2WriteErrors: Array<string | null> = []
    t2.on('error', () => {
      throw new Error('clean destroy must not emit an error')
    })
    t2.write(Buffer.from('upload'), err => {
      t2WriteErrors.push((err as NodeJS.ErrnoException | null)?.code ?? null)
    })
    expect(t2.destroyed).toBe(false)
    t2.destroy()
    expect(t2.destroyed).toBe(true)
    await closed(t2)
    expect(t2WriteErrors).toEqual(['EPIPE'])
  })

  test('fails immediately when the readable side has already ended', async () => {
    const epipe = errno('EPIPE', 'write')
    const tunnel = makeTunnel((_self, _chunk, done) => done(epipe))
    holdWriteErrorUntilRead(tunnel)

    const errors: string[] = []
    tunnel.on('data', () => {})
    tunnel.on('error', (err: NodeJS.ErrnoException) =>
      errors.push(err.code ?? ''),
    )

    tunnel.push(null)
    await new Promise(resolve => tunnel.once('end', resolve))
    expect(tunnel.readable).toBe(false)

    tunnel.destroy(epipe)
    expect(tunnel.destroyed).toBe(true)
    await closed(tunnel)
    expect(errors).toEqual(['EPIPE'])
  })
})
