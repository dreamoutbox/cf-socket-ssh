/**
 * Optional custom SSH connection settings configured in the browser (kept in memory only).
 */
export interface SshCustomConnection {
  readonly host?: string
  readonly port?: number
  readonly username?: string
  readonly privateKey?: string
  readonly hostKeyFingerprint?: string
  readonly insecureSkipHostKeyVerification?: boolean
}
