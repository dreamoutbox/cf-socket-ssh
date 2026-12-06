import { BinaryReader } from "../binary/BinaryReader.js";
import { BinaryWriter } from "../binary/BinaryWriter.js";
import { OpenSshEd25519Key } from "../crypto/OpenSshEd25519Key.js";
import { PacketTransport } from "../transport/PacketTransport.js";
import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";
import { SshHostKeyAlgorithm } from "../types/SshHostKeyAlgorithm.js";
import { SshMessageType } from "../types/SshMessageType.js";

const SSH_USERAUTH_SERVICE = "ssh-userauth";
const SSH_CONNECTION_SERVICE = "ssh-connection";
const PUBLICKEY_METHOD = "publickey";

/**
 * Executes RFC 4252 user authentication using an Ed25519 public key signature.
 */
export class SshAuthenticator {
  private readonly transport: PacketTransport;

  /**
   * Creates an authenticator bound to an encrypted SSH packet transport.
   *
   * @param transport - Encrypted packet transport after `SSH_MSG_NEWKEYS`.
   */
  public constructor(transport: PacketTransport) {
    this.transport = transport;
  }

  /**
   * Requests `ssh-userauth` and authenticates `username` via signed `ssh-ed25519` publickey auth.
   *
   * @param username - Remote SSH account name.
   * @param privateKey - Parsed OpenSSH Ed25519 private key.
   * @param sessionId - Session identifier established during initial KEX.
   */
  public async authenticatePublicKey(
    username: string,
    privateKey: OpenSshEd25519Key,
    sessionId: Uint8Array
  ): Promise<void> {
    await this.requestUserauthService();

    const publicKeyBlob = privateKey.getPublicKeyBlob();
    const signedData = new BinaryWriter()
      .writeStringBytes(sessionId)
      .writeByte(SshMessageType.UserauthRequest)
      .writeUtf8String(username)
      .writeUtf8String(SSH_CONNECTION_SERVICE)
      .writeUtf8String(PUBLICKEY_METHOD)
      .writeBoolean(true)
      .writeUtf8String(SshHostKeyAlgorithm.Ed25519)
      .writeStringBytes(publicKeyBlob)
      .toUint8Array();

    const signatureBlob = await privateKey.signSshBlob(signedData);

    const requestPayload = new BinaryWriter()
      .writeByte(SshMessageType.UserauthRequest)
      .writeUtf8String(username)
      .writeUtf8String(SSH_CONNECTION_SERVICE)
      .writeUtf8String(PUBLICKEY_METHOD)
      .writeBoolean(true)
      .writeUtf8String(SshHostKeyAlgorithm.Ed25519)
      .writeStringBytes(publicKeyBlob)
      .writeStringBytes(signatureBlob)
      .toUint8Array();

    await this.transport.sendPacket(requestPayload);
    await this.awaitUserauthResult();
  }

  private async requestUserauthService(): Promise<void> {
    const requestPayload = new BinaryWriter()
      .writeByte(SshMessageType.ServiceRequest)
      .writeUtf8String(SSH_USERAUTH_SERVICE)
      .toUint8Array();
    await this.transport.sendPacket(requestPayload);

    while (true) {
      const payload = await this.transport.readPacket();
      const messageType = payload[0] as SshMessageType | undefined;

      if (messageType === SshMessageType.ServiceAccept) {
        const acceptedService = new BinaryReader(payload.subarray(1)).readUtf8String();
        if (acceptedService !== SSH_USERAUTH_SERVICE) {
          throw new SshError(
            SshErrorCode.ProtocolError,
            `Unexpected service accepted: ${acceptedService}`
          );
        }
        return;
      }

      if (this.isIgnoredAuthTransportMessage(messageType)) {
        continue;
      }

      throw this.buildUnexpectedPacketError(payload, "service request");
    }
  }

  private async awaitUserauthResult(): Promise<void> {
    while (true) {
      const payload = await this.transport.readPacket();
      const messageType = payload[0] as SshMessageType | undefined;

      if (messageType === SshMessageType.UserauthSuccess) {
        return;
      }

      if (messageType === SshMessageType.UserauthFailure) {
        const reader = new BinaryReader(payload.subarray(1));
        const allowedMethods = reader.readNameList();
        const partialSuccess = reader.readBoolean();
        throw new SshError(
          SshErrorCode.AuthenticationFailed,
          `SSH publickey authentication failed (allowed: ${allowedMethods.join(", ")}, partial=${partialSuccess})`
        );
      }

      if (
        messageType === SshMessageType.UserauthBanner ||
        this.isIgnoredAuthTransportMessage(messageType)
      ) {
        continue;
      }

      throw this.buildUnexpectedPacketError(payload, "user authentication");
    }
  }

  private isIgnoredAuthTransportMessage(
    messageType: SshMessageType | undefined
  ): boolean {
    return (
      messageType === SshMessageType.Ignore ||
      messageType === SshMessageType.Debug ||
      messageType === SshMessageType.ExtInfo
    );
  }

  private buildUnexpectedPacketError(
    payload: Uint8Array,
    phase: string
  ): SshError {
    const messageType = payload[0] as SshMessageType | undefined;
    if (messageType === SshMessageType.Disconnect) {
      const reader = new BinaryReader(payload.subarray(1));
      const reasonCode = reader.readUint32();
      const description = reader.remaining() > 0 ? reader.readUtf8String() : "";
      return new SshError(
        SshErrorCode.Disconnected,
        `Server disconnected during ${phase} (code ${reasonCode}): ${description}`
      );
    }

    return new SshError(
      SshErrorCode.ProtocolError,
      `Unexpected SSH message ${String(messageType)} during ${phase}`
    );
  }
}
