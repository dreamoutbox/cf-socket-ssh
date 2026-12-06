import { BinaryWriter } from "../binary/BinaryWriter.js";
import { concatBytes, encodeBase64, toArrayBuffer } from "../binary/byteUtils.js";
import { SshCipherAlgorithm } from "../types/SshCipherAlgorithm.js";
import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";
import { SshKeyDerivationLabel } from "../types/SshKeyDerivationLabel.js";
import { AesCtrHmacPacketCipher } from "./AesCtrHmacPacketCipher.js";
import { AesGcmPacketCipher } from "./AesGcmPacketCipher.js";
import { PacketCipher } from "./PacketCipher.js";

/**
 * Computes a SHA-256 digest of the input bytes via Web Crypto.
 *
 * @param data - Input bytes to hash.
 */
export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(data));
  return new Uint8Array(digest);
}

/**
 * Computes an OpenSSH-format `SHA256:<base64>` host key fingerprint from a raw host key blob.
 *
 * @param hostKeyBlob - Wire-format SSH host key blob (`K_S`).
 * @returns Fingerprint string matching `ssh-keygen -lf` output.
 */
export async function computeHostKeyFingerprint(
  hostKeyBlob: Uint8Array
): Promise<string> {
  const digest = await sha256(hostKeyBlob);
  return `SHA256:${encodeBase64(digest, true)}`;
}

/**
 * Derives symmetric key or IV material according to RFC 4253 section 7.2 using SHA-256.
 *
 * @param sharedSecretK - Raw unsigned X25519 shared secret bytes (encoded as SSH `mpint` internally).
 * @param exchangeHashH - 32-byte exchange hash `H` from the current key exchange.
 * @param label - Derivation purpose byte ('A'-'F').
 * @param sessionId - Session identifier (`H` from the initial key exchange).
 * @param neededBytes - Number of derived bytes required by the negotiated algorithm.
 */
export async function deriveSshKey(
  sharedSecretK: Uint8Array,
  exchangeHashH: Uint8Array,
  label: SshKeyDerivationLabel,
  sessionId: Uint8Array,
  neededBytes: number
): Promise<Uint8Array> {
  const mpintK = new BinaryWriter().writeMpint(sharedSecretK).toUint8Array();
  let derived = await sha256(
    concatBytes([mpintK, exchangeHashH, new Uint8Array([label]), sessionId])
  );

  while (derived.byteLength < neededBytes) {
    const nextBlock = await sha256(concatBytes([mpintK, exchangeHashH, derived]));
    derived = concatBytes([derived, nextBlock]);
  }

  return derived.subarray(0, neededBytes);
}

/**
 * Instantiates a directional `PacketCipher` for the negotiated SSH cipher algorithm.
 *
 * @param algorithm - Negotiated cipher algorithm enum value.
 * @param sharedSecretK - Raw X25519 shared secret bytes.
 * @param exchangeHashH - Current key exchange hash `H`.
 * @param sessionId - Session identifier from the initial KEX.
 * @param direction - `"c2s"` for outbound encryption, `"s2c"` for inbound decryption.
 */
export async function createPacketCipher(
  algorithm: SshCipherAlgorithm,
  sharedSecretK: Uint8Array,
  exchangeHashH: Uint8Array,
  sessionId: Uint8Array,
  direction: "c2s" | "s2c"
): Promise<PacketCipher> {
  const isOutbound = direction === "c2s";
  const usage: "encrypt" | "decrypt" = isOutbound ? "encrypt" : "decrypt";
  const ivLabel = isOutbound
    ? SshKeyDerivationLabel.InitialIvClientToServer
    : SshKeyDerivationLabel.InitialIvServerToClient;
  const keyLabel = isOutbound
    ? SshKeyDerivationLabel.EncryptionKeyClientToServer
    : SshKeyDerivationLabel.EncryptionKeyServerToClient;
  const macLabel = isOutbound
    ? SshKeyDerivationLabel.IntegrityKeyClientToServer
    : SshKeyDerivationLabel.IntegrityKeyServerToClient;

  switch (algorithm) {
    case SshCipherAlgorithm.Aes256Gcm:
    case SshCipherAlgorithm.Aes128Gcm: {
      const keyBytes = algorithm === SshCipherAlgorithm.Aes256Gcm ? 32 : 16;
      const [key, iv] = await Promise.all([
        deriveSshKey(sharedSecretK, exchangeHashH, keyLabel, sessionId, keyBytes),
        deriveSshKey(sharedSecretK, exchangeHashH, ivLabel, sessionId, 12),
      ]);
      return AesGcmPacketCipher.create(key, iv, usage);
    }
    case SshCipherAlgorithm.Aes256Ctr:
    case SshCipherAlgorithm.Aes128Ctr: {
      const keyBytes = algorithm === SshCipherAlgorithm.Aes256Ctr ? 32 : 16;
      const [key, iv, macKey] = await Promise.all([
        deriveSshKey(sharedSecretK, exchangeHashH, keyLabel, sessionId, keyBytes),
        deriveSshKey(sharedSecretK, exchangeHashH, ivLabel, sessionId, 16),
        deriveSshKey(sharedSecretK, exchangeHashH, macLabel, sessionId, 32),
      ]);
      return AesCtrHmacPacketCipher.create(key, iv, macKey, usage);
    }
    default:
      throw new SshError(
        SshErrorCode.UnsupportedAlgorithm,
        `Unsupported cipher algorithm: ${String(algorithm)}`
      );
  }
}
