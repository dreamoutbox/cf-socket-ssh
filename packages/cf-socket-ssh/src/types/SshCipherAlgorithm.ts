/**
 * Supported SSH-2 symmetric encryption algorithms ordered by preference.
 */
export enum SshCipherAlgorithm {
  Aes256Gcm = "aes256-gcm@openssh.com",
  Aes128Gcm = "aes128-gcm@openssh.com",
  Aes256Ctr = "aes256-ctr",
  Aes128Ctr = "aes128-ctr",
}
