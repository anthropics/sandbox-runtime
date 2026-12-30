/**
 * Optional LongMemory provider adapter for sandbox violation memory.
 *
 * LongMemory is an optional dependency: the official npm package
 * `longmemory` (^2.1.6, ESM only, Node.js >=20 or Bun) must be installed by
 * an application that opts in, for example `npm install longmemory@^2.1.6`.
 * It is loaded lazily with `await import('longmemory')` on first use, so the
 * default in-memory SandboxViolationStore path never loads it or requires a
 * service. The default in-memory form needs no options; persistence uses
 * `{ store: 'sqlite', db_path, tenant_id, user_id }`.
 */

export type LongMemoryOptions = {
  store?: 'sqlite'
  db_path?: string
  tenant_id?: string
  user_id?: string
}

export type MemoryIngestInput = {
  user_id: string
  text: string
}

export type MemoryRecallInput = {
  text: string
  mode?: 'strict'
}

export type MemoryRecallResult = unknown

export interface MemoryProvider {
  ingest(input: MemoryIngestInput): Promise<unknown>
  recall(input: MemoryRecallInput): Promise<MemoryRecallResult>
  close(): Promise<void>
}

type NativeLongMemory = {
  ingest(input: MemoryIngestInput): Promise<unknown>
  recall(input: MemoryRecallInput): Promise<MemoryRecallResult>
  close(): Promise<void>
}

const MODULE_NAME = 'longmemory'
const VERIFIED_OPTION_KEYS = [
  'store',
  'db_path',
  'tenant_id',
  'user_id',
] as const

export function createLongMemoryProvider(
  options: LongMemoryOptions = {},
): MemoryProvider {
  let memoryPromise: Promise<NativeLongMemory> | undefined
  let closePromise: Promise<void> | undefined

  const load = (): Promise<NativeLongMemory> => {
    if (closePromise) {
      return Promise.reject(new Error('LongMemory provider is closed'))
    }
    if (!memoryPromise) {
      memoryPromise = (async () => {
        const spec: string = MODULE_NAME
        const mod = (await import(spec)) as {
          createMemory?: (
            opts?: Record<string, unknown>,
          ) => Promise<NativeLongMemory>
        }
        if (typeof mod.createMemory !== 'function') {
          throw new Error(
            'The installed longmemory package does not export createMemory',
          )
        }
        const initOptions: Record<string, unknown> = {}
        for (const key of VERIFIED_OPTION_KEYS) {
          const value = options[key]
          if (value !== undefined) {
            initOptions[key] = value
          }
        }
        if (initOptions.store !== undefined && initOptions.store !== 'sqlite') {
          throw new Error('LongMemory provider supports only store: "sqlite"')
        }
        return Object.keys(initOptions).length > 0
          ? mod.createMemory(initOptions)
          : mod.createMemory()
      })().catch(err => {
        memoryPromise = undefined
        throw err
      })
    }
    return memoryPromise
  }

  return {
    async ingest(input) {
      const memory = await load()
      return memory.ingest(input)
    },
    async recall(input) {
      const memory = await load()
      return memory.recall({ text: input.text, mode: input.mode ?? 'strict' })
    },
    close() {
      if (closePromise) {
        return closePromise
      }
      closePromise = (async () => {
        if (!memoryPromise) {
          return
        }
        let memory: NativeLongMemory
        try {
          memory = await memoryPromise
        } catch {
          return
        }
        await memory.close()
        memoryPromise = undefined
      })()
      return closePromise
    },
  }
}
