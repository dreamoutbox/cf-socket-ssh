/**
 * Async exact-byte reader passed to packet ciphers when decoding inbound wire frames.
 */
export type ReadExactBytesFn = (byteCount: number) => Promise<Uint8Array>;

/**
 * Bidirectional packet framing and cipher contract for SSH-2 binary packets.
 * Separate instances are created for client-to-server and server-to-client directions.
 */
export interface PacketCipher {
  /**
   * Frames and encrypts an SSH payload for transmission over the wire.
   *
   * @param payload - Raw SSH message payload starting with message type byte.
   * @param sequenceNumber - 32-bit unsigned outbound packet sequence number.
   * @returns Complete wire bytes ready to write to the TCP socket.
   */
  encryptPacket(payload: Uint8Array, sequenceNumber: number): Promise<Uint8Array>;

  /**
   * Reads, authenticates, and decrypts the next SSH packet from the transport stream.
   *
   * @param readExact - Exact-length byte reader backed by the inbound TCP stream.
   * @param sequenceNumber - 32-bit unsigned inbound packet sequence number.
   * @returns Decrypted, unpadded SSH message payload.
   */
  decryptPacket(
    readExact: ReadExactBytesFn,
    sequenceNumber: number
  ): Promise<Uint8Array>;
}
