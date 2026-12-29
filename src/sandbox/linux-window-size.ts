import * as fs from 'fs'

function readProc(file: string): string {
  try {
    return fs.readFileSync(file, 'utf8')
  } catch {
    // The process has exited.
    return ''
  }
}

function childrenOf(pid: number): number[] {
  let tasks: string[]
  try {
    tasks = fs.readdirSync(`/proc/${pid}/task`)
  } catch {
    return []
  }
  // The kernel lists children under the thread that forked them.
  return tasks.flatMap(tid =>
    readProc(`/proc/${pid}/task/${tid}/children`)
      .split(' ')
      .filter(Boolean)
      .map(Number),
  )
}

function hasNoControllingTerminal(pid: number): boolean {
  // The command name may hold spaces and parentheses, so count fields from
  // the last ')': state, ppid, pgrp, session, tty_nr.
  const stat = readProc(`/proc/${pid}/stat`)
  return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[4] === '0'
}

/**
 * Tell the processes under `rootPid` that the terminal was resized.
 *
 * bwrap runs with --new-session, which keeps a command from typing into the
 * caller's terminal but also leaves it without a controlling terminal. The
 * kernel sends SIGWINCH only to a terminal's foreground process group, so the
 * command never gets one, though it can still read the new size from the
 * terminal it inherited.
 *
 * A process that has a controlling terminal is skipped: the kernel tells it
 * about that terminal itself. The rest ignore SIGWINCH unless they handle it.
 */
export function forwardWindowSizeChange(rootPid: number): void {
  const pending = [rootPid]
  for (let pid = pending.pop(); pid !== undefined; pid = pending.pop()) {
    pending.push(...childrenOf(pid))
    if (!hasNoControllingTerminal(pid)) {
      continue
    }
    try {
      process.kill(pid, 'SIGWINCH')
    } catch {
      // It has exited, or runs as another user.
    }
  }
}
