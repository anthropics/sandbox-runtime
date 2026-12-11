import { describe, test, expect, spyOn } from 'bun:test'
import * as fs from 'fs'
import { getPlatform, getWslVersion } from '../../src/utils/platform.js'

describe('platform utilities', () => {
  describe('getWslVersion', () => {
    test('returns undefined on non-linux platforms', () => {
      if (process.platform === 'linux') {
        // On Linux, it might be WSL or not - skip this test
        return
      }
      expect(getWslVersion()).toBeUndefined()
    })

    test.skipIf(process.platform !== 'linux')(
      'recognizes the original WSL2 kernel release suffix',
      () => {
        const readVersion = spyOn(fs, 'readFileSync').mockReturnValue(
          'Linux version 4.19.104-microsoft-standard (oe-user@oe-host) (gcc version 8.2.0 (GCC)) #1 SMP Wed Feb 19 06:37:35 UTC 2020\n',
        )
        try {
          expect(getWslVersion()).toBe('2')
        } finally {
          readVersion.mockRestore()
        }
      },
    )
  })

  describe('getPlatform', () => {
    test('returns macos on darwin', () => {
      if (process.platform === 'darwin') {
        expect(getPlatform()).toBe('macos')
      }
    })

    test('returns windows on win32', () => {
      if (process.platform === 'win32') {
        expect(getPlatform()).toBe('windows')
      }
    })

    test('returns linux on linux', () => {
      if (process.platform === 'linux') {
        expect(getPlatform()).toBe('linux')
      }
    })
  })
})
