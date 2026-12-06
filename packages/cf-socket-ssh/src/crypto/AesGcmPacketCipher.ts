import {
  concatBytes,
  decodeUint32,
  encodeUint32,
  incrementBigEndian,
  toArrayBuffer,
} from "../binary/byteUtils.js";
import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";
import { PacketCipher, ReadExactBytesFn } from "./PacketCipher.js";
import {
  assertValidPacketLength,
  computePaddingLength,
  randomPaddingBytes,
  stripPacketPadding,
} from "./packetFraming.js";

const AES_GCM_BLOCK_SIZE = 16;
const AES_GCM_IV_LENGTH = 12;
const AES_GCM_FIXED_IV_PREFIX_LENGTH = 4;
const AES_GCM_TAG_LENGTH_BYTES = 16;
const AES_GCM_TAG_LENGTH_BITS = 128;

/**
 * OpenSSH AEAD packet cipher implementing `aes256-gcm@openssh.com` and `aes128-gcm@openssh.com`.
 *
 * Wire format: `cleartext_length(4) || aes_gcm_encrypt(padding_len || payload || padding, aad=cleartext_length) || tag(16)`.
 * The 12-byte nonce consists of a 4-byte fixed prefix plus an 8-byte big-endian invocation counter incremented per packet.
 */
export class AesGcmPacketCipher implements PacketCipher {
  private readonly key: CryptoKey;
  private readonly iv: Uint8Array;

  private constructor(key: CryptoKey, iv: Uint8Array) {
    this.key = key;
    this.iv = iv;
  }

  /**
   * Imports a raw 16-byte or 32-byte AES-GCM key and initializes the 12-byte IV state.
   *
   * @param rawKey - Raw AES key bytes (16 for AES-128, 32 for AES-256).
   * @param initialIv - 12-byte initial IV derived from SSH KEX.
   * @param usage - Directional key usage (`"encrypt"` for outbound, `"decrypt"` for inbound).
   */
  public static async create(
    rawKey: Uint8Array,
    initialIv: Uint8Array,
    usage: "encrypt" | "decrypt"
  ): Promise<AesGcmPacketCipher> {
    const key = await crypto.subtle.importKey(
      "raw",
      toArrayBuffer(rawKey),
      { name: "AES-GCM" },
      false,
      [usage]
    );
    const ivCopy = new Uint8Array(initialIv.subarray(0, AES_GCM_IV_LENGTH));
    return new AesGcmPacketCipher(key, ivCopy);
  }

  /**
   * Encrypts and authenticates an SSH payload using OpenSSH AES-GCM framing.
   *
   * @param payload - Raw SSH payload bytes.
   * @param _sequenceNumber - Unused; AES-GCM uses its own 64-bit invocation counter in the IV.
   */
  public async encryptPacket(
    payload: Uint8Array,
    _sequenceNumber: number
  ): Promise<Uint8Array> {
    // OpenSSH AEAD aligns only the encrypted body (excluding the 4-byte cleartext length) to 16 bytes.
    const paddingLength = computePaddingLength(1 + payload.byteLength, AES_GCM_BLOCK_SIZE);
    const packetLength = 1 + payload.byteLength + paddingLength;
    const aad = encodeUint32(packetLength);
    const plaintext = concatBytes([
      new Uint8Array([paddingLength]),
      payload,
      randomPaddingBytes(paddingLength),
    ]);

    const ivSnapshot = toArrayBuffer(this.iv);
    incrementBigEndian(this.iv, AES_GCM_FIXED_IV_PREFIX_LENGTH, 1);

    const ciphertextWithTag = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: ivSnapshot,
          additionalData: toArrayBuffer(aad),
          tagLength: AES_GCM_TAG_LENGTH_BITS,
        },
        this.key,
        toArrayBuffer(plaintext)
      )
    );

    return concatBytes([aad, ciphertextWithTag]);
  }

  /**
   * Reads, authenticates, and decrypts an OpenSSH AES-GCM packet from the stream.
   *
   * @param readExact - Exact-byte reader for the inbound stream.
   * @param _sequenceNumber - Unused; AES-GCM uses its own 64-bit invocation counter in the IV.
   */
  public async decryptPacket(
    readExact: ReadExactBytesFn,
    _sequenceNumber: number
  ): Promise<Uint8Array> {
    const aad = await readExact(4);
    const packetLength = decodeUint32(aad, 0);
    assertValidPacketLength(packetLength);

    if (packetLength % AES_GCM_BLOCK_SIZE !== 0) {
      throw new SshError(
        SshErrorCode.ProtocolError,
        `AES-GCM packet length ${packetLength} is not aligned to ${AES_GCM_BLOCK_SIZE} bytes`
      );
    }

    const ciphertextWithTag = await readExact(packetLength + AES_GCM_TAG_LENGTH_BYTES);
    const ivSnapshot = toArrayBuffer(this.iv);
    incrementBigEndian(this.iv, AES_GCM_FIXED_IV_PREFIX_LENGTH, 1);

    let plaintext: Uint8Array;
    try {
      plaintext = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: ivSnapshot,
            additionalData: toArrayBuffer(aad),
            tagLength: AES_GCM_TAG_LENGTH_BITS,
          },
          this.key,
          toArrayBuffer(ciphertextWithTag)
        )
      );
    } catch (error) {
      throw new SshError(
        SshErrorCode.IntegrityError,
        "AES-GCM packet authentication failed",
        error
      );
    }

    return stripPacketPadding(plaintext);
  }
}
