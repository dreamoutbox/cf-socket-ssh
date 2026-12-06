/**
 * Supported SSH-2 key exchange algorithms and protocol extension markers.
 */
export enum SshKexAlgorithm {
  Curve25519Sha256 = "curve25519-sha256",
  Curve25519Sha256Libssh = "curve25519-sha256@libssh.org",
  StrictClientMarker = "kex-strict-c-v00@openssh.com",
  StrictServerMarker = "kex-strict-s-v00@openssh.com",
}
