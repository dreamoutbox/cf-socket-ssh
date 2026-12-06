import { BinaryReader } from "../binary/BinaryReader.js";
import { BinaryWriter } from "../binary/BinaryWriter.js";
import { concatBytes, decodeBase64, toArrayBuffer } from "../binary/byteUtils.js";
import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";
import { SshHostKeyAlgorithm } from "../types/SshHostKeyAlgorithm.js";

const OPENSSH_PEM_HEADER = "-----BEGIN OPENSSH PRIVATE KEY-----";
const OPENSSH_PEM_FOOTER = "-----END OPENSSH PRIVATE KEY-----";
const OPENSSH_AUTH_MAGIC = "openssh-key-v1\0";
const ED25519_SEED_LENGTH = 32;
const ED25519_PUBLIC_KEY_LENGTH = 32;
const ED25519_PRIVATE_BLOB_LENGTH = 64;

/**
 * RFC 8410 ASN.1 DER PKCS#8 prefix for a 32-byte Ed25519 private key seed.
 * Structure: SEQUENCE { version(0), AlgId(1.3.101.112), OCTET STRING { OCTET STRING(seed) } }.
 */
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const utf8Decoder = new TextDecoder();

/**
 * Parses and holds an OpenSSH Ed25519 private key backed by the Web Crypto API.
 */
export class OpenSshEd25519Key {
  public readonly publicKeyRaw: Uint8Array;
  public readonly comment: string;
  private readonly cryptoKey: CryptoKey;

  private constructor(
    publicKeyRaw: Uint8Array,
    comment: string,
    cryptoKey: CryptoKey
  ) {
    this.publicKeyRaw = publicKeyRaw;
    this.comment = comment;
    this.cryptoKey = cryptoKey;
  }

  /**
   * Parses an unencrypted OpenSSH Ed25519 private key PEM string and imports it into Web Crypto.
   *
   * @param pem - Full contents of an OpenSSH `id_ed25519` private key file.
   * @returns Ready-to-sign Ed25519 key instance.
   *
   * @example
   * const key = await OpenSshEd25519Key.fromPem(env.SSH_PRIVATE_KEY);
   */
  public static async fromPem(pem: string): Promise<OpenSshEd25519Key> {
    const body = extractOpenSshPemBody(pem);
    const decoded = decodeBase64(body);
    const reader = new BinaryReader(decoded);

    const magic = utf8Decoder.decode(reader.readBytes(OPENSSH_AUTH_MAGIC.length));
    if (magic !== OPENSSH_AUTH_MAGIC) {
      throw new SshError(
        SshErrorCode.InvalidKey,
        "Invalid OpenSSH private key magic header"
      );
    }

    const cipherName = reader.readUtf8String();
    const kdfName = reader.readUtf8String();
    reader.readStringBytes(); // kdfOptions

    if (cipherName !== "none" || kdfName !== "none") {
      throw new SshError(
        SshErrorCode.InvalidKey,
        `Encrypted OpenSSH private keys are not supported (cipher=${cipherName}, kdf=${kdfName})`
      );
    }

    const keyCount = reader.readUint32();
    if (keyCount < 1) {
      throw new SshError(SshErrorCode.InvalidKey, "OpenSSH key file contains no keys");
    }

    for (let i = 0; i < keyCount; i++) {
      reader.readStringBytes(); // public key blobs
    }

    const privateSection = new BinaryReader(reader.readStringBytes());
    const checkInt1 = privateSection.readUint32();
    const checkInt2 = privateSection.readUint32();
    if (checkInt1 !== checkInt2) {
      throw new SshError(
        SshErrorCode.InvalidKey,
        "OpenSSH private key integrity check failed (mismatched checkints)"
      );
    }

    const keyType = privateSection.readUtf8String();
    if (keyType !== SshHostKeyAlgorithm.Ed25519) {
      throw new SshError(
        SshErrorCode.InvalidKey,
        `Unsupported SSH key type "${keyType}"; only "${SshHostKeyAlgorithm.Ed25519}" is supported`
      );
    }

    const pubKeyBytes = privateSection.readStringBytes();
    const privKeyBytes = privateSection.readStringBytes();
    const comment = privateSection.readUtf8String();

    if (
      pubKeyBytes.byteLength !== ED25519_PUBLIC_KEY_LENGTH ||
      privKeyBytes.byteLength !== ED25519_PRIVATE_BLOB_LENGTH
    ) {
      throw new SshError(SshErrorCode.InvalidKey, "Malformed Ed25519 key material length");
    }

    const seed = privKeyBytes.subarray(0, ED25519_SEED_LENGTH);
    const pkcs8Der = concatBytes([ED25519_PKCS8_PREFIX, seed]);
    const cryptoKey = await crypto.subtle.importKey(
      "pkcs8",
      toArrayBuffer(pkcs8Der),
      { name: "Ed25519" },
      false,
      ["sign"]
    );

    return new OpenSshEd25519Key(new Uint8Array(pubKeyBytes), comment, cryptoKey);
  }

  /**
   * Builds the RFC 8709 wire-format public key blob (`string "ssh-ed25519" || string pubkey32`).
   */
  public getPublicKeyBlob(): Uint8Array {
    return new BinaryWriter()
      .writeUtf8String(SshHostKeyAlgorithm.Ed25519)
      .writeStringBytes(this.publicKeyRaw)
      .toUint8Array();
  }

  /**
   * Signs arbitrary data using Ed25519 and returns the SSH wire-format signature blob.
   *
   * @param data - Payload bytes to sign.
   * @returns SSH signature blob (`string "ssh-ed25519" || string sig64`).
   */
  public async signSshBlob(data: Uint8Array): Promise<Uint8Array> {
    const rawSig = new Uint8Array(
      await crypto.subtle.sign({ name: "Ed25519" }, this.cryptoKey, toArrayBuffer(data))
    );

    return new BinaryWriter()
      .writeUtf8String(SshHostKeyAlgorithm.Ed25519)
      .writeStringBytes(rawSig)
      .toUint8Array();
  }
}

function extractOpenSshPemBody(pem: string): string {
  const normalized = pem.trim();
  const startIdx = normalized.indexOf(OPENSSH_PEM_HEADER);
  const endIdx = normalized.indexOf(OPENSSH_PEM_FOOTER);

  if (startIdx === -1 || endIdx === -1 || endIdx <= startIdx) {
    throw new SshError(
      SshErrorCode.InvalidKey,
      `Private key must be in OpenSSH PEM format (${OPENSSH_PEM_HEADER})`
    );
  }

  return normalized.slice(startIdx + OPENSSH_PEM_HEADER.length, endIdx);
}
