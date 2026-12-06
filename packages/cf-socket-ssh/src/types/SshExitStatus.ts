/**
 * Final process termination metadata reported by an SSH session channel.
 */
export interface SshExitStatus {
  /** Numeric exit code if the process exited normally, otherwise `null`. */
  readonly exitCode: number | null;
  /** POSIX signal name (without `SIG` prefix) if terminated by a signal, otherwise `null`. */
  readonly exitSignal: string | null;
}
