import { concatBytes, decodeUint32, encodeUint32 } from "../binary/byteUtils.js";
import { PacketCipher, ReadExactBytesFn } from "./PacketCipher.js";
import {
  assertValidPacketLength,
  computePaddingLength,
  randomPaddingBytes,
  stripPacketPadding,
} from "./packetFraming.js";

const PLAIN_BLOCK_SIZE = 8;

/**
 * Cleartext SSH-2 binary packet framing used during initial key exchange before `SSH_MSG_NEWKEYS`.
 */
export class PlainPacketCipher implements PacketCipher {
  /**
   * Frames a plaintext SSH packet aligned to 8 bytes with random padding.
   *
   * @param payload - Unencrypted SSH message payload.
   * @param _sequenceNumber - Unused for cleartext transport.
   */
  public async encryptPacket(
    payload: Uint8Array,
    _sequenceNumber: number
  ): Promise<Uint8Array> {
    const paddingLength = computePaddingLength(4 + 1 + payload.byteLength, PLAIN_BLOCK_SIZE);
    const packetLength = 1 + payload.byteLength + paddingLength;
    return concatBytes([
      encodeUint32(packetLength),
      new Uint8Array([paddingLength]),
      payload,
      randomPaddingBytes(paddingLength),
    ]);
  }

  /**
   * Reads and unframes a plaintext SSH packet from the byte stream.
   *
   * @param readExact - Exact-byte reader for the inbound stream.
   * @param _sequenceNumber - Unused for cleartext transport.
   */
  public async decryptPacket(
    readExact: ReadExactBytesFn,
    _sequenceNumber: number
  ): Promise<Uint8Array> {
    const lengthBytes = await readExact(4);
    const packetLength = decodeUint32(lengthBytes, 0);
    assertValidPacketLength(packetLength);

    const body = await readExact(packetLength);
    return stripPacketPadding(body);
  }
}
