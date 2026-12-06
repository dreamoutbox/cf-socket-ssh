import { SshHostKeyInfo } from "./SshHostKeyInfo.js";
import { SshTransport } from "./SshTransport.js";

/**
 * Configuration options for opening an SSH-2 connection.
 */
export interface SshConnectOptions {
  /** Remote SSH server hostname or IP address. */
  readonly host: string;
  /** Remote SSH server TCP port. Defaults to 22. */
  readonly port?: number;
  /** SSH login username. */
  readonly username: string;
  /** Unencrypted OpenSSH Ed25519 private key in PEM format (`-----BEGIN OPENSSH PRIVATE KEY-----`). */
  readonly privateKey: string;
  /**
   * Expected server host key SHA-256 fingerprint (`SHA256:...`).
   * At least one of `hostKeyFingerprint`, `verifyHostKey`, or `insecureSkipHostKeyVerification` must be provided.
   */
  readonly hostKeyFingerprint?: string;
  /**
   * Custom host key verifier callback invoked after cryptographic signature verification succeeds.
   * Return `true` to accept the host key or `false` to abort the connection.
   */
  readonly verifyHostKey?: (info: SshHostKeyInfo) => boolean | Promise<boolean>;
  /**
   * Disables host key pinning when set to `true`.
   * Only use in ephemeral development environments where MITM risk is acceptable.
   */
  readonly insecureSkipHostKeyVerification?: boolean;
  /** Optional custom transport (defaults to `cloudflare:sockets`). */
  readonly transport?: SshTransport;
  /** Optional handshake timeout in milliseconds. Defaults to 15000. */
  readonly handshakeTimeoutMs?: number;
}
