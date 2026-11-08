import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  cleanupBwrapMountPoints,
  wrapCommandWithSandboxLinux,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { isLinux } from '../helpers/platform.js'
import { bwrapCanNamespaceNetwork } from '../helpers/bwrap-namespace.js'

const has = (program: string): boolean =>
  spawnSync('which', [program]).status === 0

/**
 * The two relays inside the sandbox are started in the background. Here a
 * stand-in for socat starts them late, not at all, or without ever listening,
 * and the command's first action is to connect to both ports.
 */
describe.if(isLinux && bwrapCanNamespaceNetwork() && has('socat'))(
  'the relays listen before the command starts',
  () => {
    let dir: string
    let connectFirst: string

    beforeAll(() => {
      dir = realpathSync(mkdtempSync(join(tmpdir(), 'relays-listen-')))
      for (const socket of [
        'http.sock',
        'socks.sock',
        'host1.sock',
        'host2.sock',
      ]) {
        writeFileSync(join(dir, socket), '')
      }
      connectFirst = join(dir, 'connect-first.sh')
      writeFileSync(
        connectFirst,
        'for p in 3128 1080; do\n' +
          '  (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && echo "$p up" || echo "$p refused"\n' +
          'done\n',
      )
    })

    afterAll(() => {
      cleanupBwrapMountPoints({ force: true })
      rmSync(dir, { recursive: true, force: true })
    })

    /** Runs `command` wrapped, with `script` standing in for socat. */
    async function run(
      script: string,
      {
        binShell = 'bash',
        command = `bash ${connectFirst}`,
        firstOnPath,
        ...rest
      }: {
        binShell?: string
        command?: string
        /** A directory put first on the PATH the sandbox starts with. */
        firstOnPath?: string
        allowAllUnixSockets?: boolean
        hostPortSockets?: { port: number; socketPath: string }[]
      } = {},
    ): Promise<{ lines: string[]; ms: number }> {
      const socatPath = join(dir, 'socat-stand-in')
      writeFileSync(socatPath, `#!/bin/sh\n${script}\n`, { mode: 0o755 })
      const wrapped = await wrapCommandWithSandboxLinux({
        command,
        needsNetworkRestriction: true,
        httpSocketPath: join(dir, 'http.sock'),
        socksSocketPath: join(dir, 'socks.sock'),
        readConfig: { denyOnly: [] },
        writeConfig: { allowOnly: [dir], denyWithinAllow: [] },
        socatPath,
        binShell,
        ...rest,
      })
      const started = performance.now()
      const result = spawnSync(wrapped, {
        shell: true,
        encoding: 'utf8',
        timeout: 30000,
        env: firstOnPath
          ? { ...process.env, PATH: `${firstOnPath}:${process.env.PATH}` }
          : process.env,
      })
      expect(result.stderr ?? '').not.toContain('bwrap:')
      return {
        lines: result.stdout.trim().split('\n'),
        ms: performance.now() - started,
      }
    }

    // Later than a command needs to get to its first connection, and well
    // within the wait's patience of 0.3 s.
    const late = 'sleep 0.1\nexec socat "$@"'
    const shells = ['bash', 'sh', 'zsh'].filter(has)
    for (const binShell of shells) {
      it(`finds both relays listening when they start late, under ${binShell}`, async () => {
        expect((await run(late, { binShell })).lines).toEqual([
          '3128 up',
          '1080 up',
        ])
      })
    }

    for (const port of [3128, 1080]) {
      it(`waits for the relay on ${port} when it is the later one`, async () => {
        const later = `case "$1" in *:${port},*) sleep 0.15 ;; esac\nexec socat "$@"`
        expect((await run(later)).lines).toEqual(['3128 up', '1080 up'])
      })
    }

    for (const binShell of shells) {
      it(`waits for the relays of network.allowLocalPorts ports too, under ${binShell}`, async () => {
        const later = `case "$1" in *:25432,* | *:25433,*) sleep 0.15 ;; esac\nexec socat "$@"`
        const { lines } = await run(later, {
          binShell,
          // bash for /dev/tcp; the shell under test is the one srt runs.
          command: `bash -c '${[25432, 25433]
            .map(
              p =>
                `(exec 3<>/dev/tcp/127.0.0.1/${p}) 2>/dev/null && echo "${p} up" || echo "${p} refused"`,
            )
            .join('; ')}'`,
          hostPortSockets: [
            { port: 25432, socketPath: join(dir, 'host1.sock') },
            { port: 25433, socketPath: join(dir, 'host2.sock') },
          ],
        })
        expect(lines).toEqual(['25432 up', '25433 up'])
      })
    }

    // Which family a plain TCP-LISTEN takes is socat's choice, and differs by
    // version. These two stand-ins make it, so that the socat here does not.
    it('listens on IPv4 where socat cannot on IPv6, and would', async () => {
      const noIPv6 =
        'case "$1" in TCP-LISTEN:* | TCP6-LISTEN:*) exit 1 ;; esac\nexec socat "$@"'
      expect((await run(noIPv6)).lines).toEqual(['3128 up', '1080 up'])
    })

    it.if(existsSync('/proc/net/if_inet6'))(
      'serves ::1 as well as 127.0.0.1, whatever socat would take',
      async () => {
        const { lines } = await run('exec socat -4 "$@"', {
          command:
            'for at in 127.0.0.1/3128 127.0.0.1/1080 ::1/3128 ::1/1080; do\n' +
            '  (exec 3<>/dev/tcp/$at) 2>/dev/null && echo "$at up" || echo "$at refused"\n' +
            'done',
        })
        expect(lines).toEqual([
          '127.0.0.1/3128 up',
          '127.0.0.1/1080 up',
          '::1/3128 up',
          '::1/1080 up',
        ])
      },
    )

    // There, and never listening.
    const stopped = 'kill -STOP $$'

    it('runs out of patience only with a relay that is there and never listens', async () => {
      const stuck = await run(stopped)
      expect(stuck.lines).toEqual(['3128 refused', '1080 refused'])
      // One that has exited is not waited for.
      const exited = await run('exit 1')
      expect(exited.lines).toEqual(['3128 refused', '1080 refused'])
      expect(stuck.ms - exited.ms).toBeGreaterThan(150)
      expect(stuck.ms - exited.ms).toBeLessThan(1500)
      // And the wait ends when both listen, which every shell has to see.
      for (const binShell of shells) {
        const listening = await run('exec socat "$@"', { binShell })
        expect(listening.lines).toEqual(['3128 up', '1080 up'])
        expect(stuck.ms - listening.ms).toBeGreaterThan(150)
      }
    })

    it('starts no program of its own, which would run before the seccomp filter is on', async () => {
      // What a wait might reach for is planted first on PATH, and the relays
      // stand still, so the wait goes on to the end of its patience.
      const planted = join(dir, 'planted')
      const marker = join(planted, 'RAN')
      mkdirSync(planted)
      for (const name of [
        'sleep',
        'cat',
        'grep',
        'sed',
        'awk',
        'cut',
        'date',
      ]) {
        writeFileSync(
          join(planted, name),
          `#!/bin/sh\necho ${name} >> ${marker}\nexit 1\n`,
          { mode: 0o755 },
        )
      }
      for (const binShell of shells) {
        const { lines } = await run(stopped, {
          binShell,
          command: 'echo ran',
          firstOnPath: planted,
        })
        expect(lines).toEqual(['ran'])
        expect(existsSync(marker)).toBe(false)
      }
    }, 20000)

    it('leaves no variable of its own to a command run in the same shell', async () => {
      // Without the seccomp helper the command is evaluated by the shell
      // that waited.
      const { lines } = await run(late, {
        command: `set | grep -c '^_srt_'; bash ${connectFirst}`,
        allowAllUnixSockets: true,
      })
      expect(lines).toEqual(['0', '3128 up', '1080 up'])
    })
  },
)
