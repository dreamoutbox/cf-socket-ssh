import { SshExitStatus } from "./SshExitStatus.js";

/**
 * Aggregated result of executing a single command over SSH.
 */
export interface SshExecResult extends SshExitStatus {
  /** Decoded UTF-8 standard output produced by the command. */
  readonly stdout: string;
  /** Decoded UTF-8 standard error produced by the command. */
  readonly stderr: string;
}
