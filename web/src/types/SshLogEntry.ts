import { SshExecutionMode } from './SshExecutionMode'

/**
 * Single executed SSH command record displayed in the terminal log.
 */
export interface SshLogEntry {
  readonly id: number
  readonly command: string
  readonly mode: SshExecutionMode
  stdout: string
  stderr: string
  exitCode: number | null
  durationMs: number | null
  reusedSession: boolean | null
  hostKeyFingerprint: string | null
  error: string | null
  running: boolean
}
