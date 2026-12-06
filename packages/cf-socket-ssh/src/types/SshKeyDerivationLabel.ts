/**
 * RFC 4253 section 7.2 key derivation purpose letters.
 */
export enum SshKeyDerivationLabel {
  InitialIvClientToServer = 0x41, // 'A'
  InitialIvServerToClient = 0x42, // 'B'
  EncryptionKeyClientToServer = 0x43, // 'C'
  EncryptionKeyServerToClient = 0x44, // 'D'
  IntegrityKeyClientToServer = 0x45, // 'E'
  IntegrityKeyServerToClient = 0x46, // 'F'
}
