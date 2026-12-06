import {
  concatBytes,
  constantTimeEqual,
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

const AES_CTR_BLOCK_SIZE = 16;
const AES_CTR_COUNTER_BITS = 128;
const HMAC_SHA256_LENGTH = 32;

/**
 * RFC 4344 + RFC 6668 packet cipher implementing `aes256-ctr` / `aes128-ctr` with `hmac-sha2-256`.
 * Maintains a continuous 128-bit big-endian block counter across sequential packets.
 */
export class AesCtrHmacPacketCipher implements PacketCipher {
  private readonly cipherKey: CryptoKey;
  private readonly macKey: CryptoKey;
  private readonly counter: Uint8Array;

  private constructor(
    cipherKey: CryptoKey,
    macKey: CryptoKey,
    counter: Uint8Array
  ) {
    this.cipherKey = cipherKey;
    this.macKey = macKey;
    this.counter = counter;
  }

  /**
   * Imports raw AES-CTR and HMAC-SHA256 keys and initializes the 16-byte counter block.
   *
   * @param rawCipherKey - 16-byte (AES-128) or 32-byte (AES-256) key.
   * @param initialCounter - 16-byte initial IV from SSH KEX.
   * @param rawMacKey - 32-byte HMAC-SHA256 integrity key.
   * @param usage - Directional key usage (`"encrypt"` for outbound, `"decrypt"` for inbound).
   */
  public static async create(
    rawCipherKey: Uint8Array,
    initialCounter: Uint8Array,
    rawMacKey: Uint8Array,
    usage: "encrypt" | "decrypt"
  ): Promise<AesCtrHmacPacketCipher> {
    const cipherKey = await crypto.subtle.importKey(
      "raw",
      toArrayBuffer(rawCipherKey),
      { name: "AES-CTR" },
      false,
      [usage]
    );
    const macKey = await crypto.subtle.importKey(
      "raw",
      toArrayBuffer(rawMacKey),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const counterCopy = new Uint8Array(initialCounter.subarray(0, AES_CTR_BLOCK_SIZE));
    return new AesCtrHmacPacketCipher(cipherKey, macKey, counterCopy);
  }

  /**
   * Encrypts an SSH packet with AES-CTR and appends an Encrypt-and-MAC HMAC-SHA256 tag.
   *
   * @param payload - Raw SSH message payload.
   * @param sequenceNumber - 32-bit unsigned outbound packet sequence number.
   */
  public async encryptPacket(
    payload: Uint8Array,
    sequenceNumber: number
  ): Promise<Uint8Array> {
    const paddingLength = computePaddingLength(4 + 1 + payload.byteLength, AES_CTR_BLOCK_SIZE);
    const packetLength = 1 + payload.byteLength + paddingLength;
    const rawPacket = concatBytes([
      encodeUint32(packetLength),
      new Uint8Array([paddingLength]),
      payload,
      randomPaddingBytes(paddingLength),
    ]);

    const mac = await this.computeMac(sequenceNumber, rawPacket);
    const ciphertext = await this.transformBlocks(rawPacket, "encrypt");
    return concatBytes([ciphertext, mac]);
  }

  /**
   * Reads, decrypts, and verifies an AES-CTR + HMAC-SHA256 SSH packet from the stream.
   *
   * @param readExact - Exact-byte reader for the inbound stream.
   * @param sequenceNumber - 32-bit unsigned inbound packet sequence number.
   */
  public async decryptPacket(
    readExact: ReadExactBytesFn,
    sequenceNumber: number
  ): Promise<Uint8Array> {
    const firstCipherBlock = await readExact(AES_CTR_BLOCK_SIZE);
    const firstPlainBlock = await this.transformBlocks(firstCipherBlock, "decrypt");
    const packetLength = decodeUint32(firstPlainBlock, 0);
    assertValidPacketLength(packetLength);

    const totalEncryptedLength = 4 + packetLength;
    if (totalEncryptedLength < AES_CTR_BLOCK_SIZE || totalEncryptedLength % AES_CTR_BLOCK_SIZE !== 0) {
      throw new SshError(
        SshErrorCode.ProtocolError,
        `AES-CTR packet length ${packetLength} is not block-aligned`
      );
    }

    const remainingEncryptedLength = totalEncryptedLength - AES_CTR_BLOCK_SIZE;
    const remainingCipher =
      remainingEncryptedLength > 0 ? await readExact(remainingEncryptedLength) : new Uint8Array(0);
    const receivedMac = await readExact(HMAC_SHA256_LENGTH);

    const remainingPlain =
      remainingCipher.byteLength > 0
        ? await this.transformBlocks(remainingCipher, "decrypt")
        : new Uint8Array(0);

    const rawPacket = concatBytes([firstPlainBlock, remainingPlain]);
    const expectedMac = await this.computeMac(sequenceNumber, rawPacket);
    if (!constantTimeEqual(expectedMac, receivedMac)) {
      throw new SshError(SshErrorCode.IntegrityError, "HMAC-SHA256 packet verification failed");
    }

    return stripPacketPadding(rawPacket.subarray(4));
  }

  private async transformBlocks(
    input: Uint8Array,
    mode: "encrypt" | "decrypt"
  ): Promise<Uint8Array> {
    const counterSnapshot = toArrayBuffer(this.counter);
    incrementBigEndian(this.counter, 0, input.byteLength / AES_CTR_BLOCK_SIZE);

    const params = {
      name: "AES-CTR",
      counter: counterSnapshot,
      length: AES_CTR_COUNTER_BITS,
    };
    const result =
      mode === "encrypt"
        ? await crypto.subtle.encrypt(params, this.cipherKey, toArrayBuffer(input))
        : await crypto.subtle.decrypt(params, this.cipherKey, toArrayBuffer(input));
    return new Uint8Array(result);
  }

  private async computeMac(
    sequenceNumber: number,
    rawPacket: Uint8Array
  ): Promise<Uint8Array> {
    const macInput = concatBytes([encodeUint32(sequenceNumber), rawPacket]);
    const signature = await crypto.subtle.sign(
      { name: "HMAC" },
      this.macKey,
      toArrayBuffer(macInput)
    );
    return new Uint8Array(signature);
  }
}
