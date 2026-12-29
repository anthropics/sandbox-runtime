import { describe, it, expect, beforeAll, afterAll } from 'bun:test'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { quote } from '../../src/utils/shell-quote.js'
import { bwrapCanNamespaceNetwork } from '../helpers/bwrap-namespace.js'
import { isLinux } from '../helpers/platform.js'

describe.if(isLinux && bwrapCanNamespaceNetwork())(
  'Linux terminal resize',
  () => {
    let dir: string

    beforeAll(() => {
      dir = mkdtempSync(join(tmpdir(), 'srt-window-size-'))
    })

    afterAll(() => {
      rmSync(dir, { recursive: true, force: true })
    })

    it('tells the sandboxed command, which has no controlling terminal', () => {
      const ready = join(dir, 'ready')
      const settings = join(dir, 'settings.json')
      writeFileSync(
        settings,
        JSON.stringify({
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [dir], denyWrite: [] },
        }),
      )

      // Field 7 of stat is tty_nr. 0 shows that --new-session still applies.
      const command = [
        `trap 'echo "resized to $(stty size)"; exit 0' WINCH`,
        'echo "tty_nr=$(cut -d" " -f7 /proc/$$/stat)"',
        `touch ${quote([ready])}`,
        'for _ in $(seq 100); do sleep 0.1; done',
        'echo "never told"',
      ].join('\n')
      const cli = join(process.cwd(), 'src', 'cli.ts')
      const srt = quote([
        'bun',
        'run',
        cli,
        '--settings',
        settings,
        '-c',
        command,
      ])

      // script(1) runs this on a terminal of its own, which stty resizes once
      // the command is ready. The kernel then sends srt a SIGWINCH.
      const onTerminal = join(dir, 'on-terminal.sh')
      writeFileSync(
        onTerminal,
        [
          'stty rows 24 cols 80',
          `{ until [ -e ${quote([ready])} ]; do sleep 0.1; done; stty rows 40 cols 120 </dev/tty; } &`,
          srt,
        ].join('\n'),
      )
      const result = spawnSync(
        'script',
        ['-qec', quote(['bash', onTerminal]), '/dev/null'],
        { encoding: 'utf8', timeout: 25000 },
      )

      expect(result.stdout).toContain('tty_nr=0')
      expect(result.stdout).toContain('resized to 40 120')
      expect(result.status).toBe(0)
    }, 30000)
  },
)
