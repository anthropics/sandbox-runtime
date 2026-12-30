import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'

if (typeof globalThis.Bun === 'undefined') {
  const { register } = await import('node:module')
  register('./longmemory-typescript-loader.mjs', import.meta.url)
}

const { createLongMemoryProvider } = await import(
  '../../src/sandbox/longmemory-provider.ts'
)

describe('LongMemory provider adapter', () => {
  const providers = []

  afterEach(async () => {
    while (providers.length > 0) {
      await providers.pop().close()
    }
  })

  it('ingests and recalls through the installed longmemory package', async () => {
    const provider = createLongMemoryProvider()
    providers.push(provider)

    await provider.ingest({ user_id: 'alice', text: 'I prefer TypeScript' })
    const result = await provider.recall({ text: 'What language?' })

    assert.ok(result)
    assert.ok(Array.isArray(result.items))
    assert.ok(result.items.length > 0)
  })

  it('accepts the verified persistent sqlite options without loading the native store', async () => {
    const provider = createLongMemoryProvider({
      store: 'sqlite',
      db_path: './longmemory-provider-test.db',
      tenant_id: 'acme',
      user_id: 'alice',
    })
    providers.push(provider)

    await provider.close()
    await provider.close()
  })

  it('rejects stores outside the verified sqlite option', async () => {
    const provider = createLongMemoryProvider({ store: 'memory' })
    providers.push(provider)

    await assert.rejects(
      provider.ingest({ user_id: 'alice', text: 'I prefer TypeScript' }),
      /supports only store: "sqlite"/,
    )
  })

  it('rejects use after close', async () => {
    const provider = createLongMemoryProvider()
    providers.push(provider)

    await provider.close()
    await assert.rejects(
      provider.ingest({ user_id: 'alice', text: 'after close' }),
      /closed/,
    )
  })
})
