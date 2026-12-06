import { BinaryReader } from "../binary/BinaryReader.js";
import { BinaryWriter } from "../binary/BinaryWriter.js";
import { toArrayBuffer } from "../binary/byteUtils.js";
import {
  computeHostKeyFingerprint,
  createPacketCipher,
  sha256,
} from "../crypto/KeyDerivation.js";
import { PacketTransport } from "../transport/PacketTransport.js";
import { SshCipherAlgorithm } from "../types/SshCipherAlgorithm.js";
import { SshConnectOptions } from "../types/SshConnectOptions.js";
import { SshDisconnectReason } from "../types/SshDisconnectReason.js";
import { SshError } from "../types/SshError.js";
import { SshErrorCode } from "../types/SshErrorCode.js";
import { SshHostKeyAlgorithm } from "../types/SshHostKeyAlgorithm.js";
import { SshHostKeyInfo } from "../types/SshHostKeyInfo.js";
import { SshKexAlgorithm } from "../types/SshKexAlgorithm.js";
import { SshMacAlgorithm } from "../types/SshMacAlgorithm.js";
import { SshMessageType } from "../types/SshMessageType.js";

const CLIENT_KEX_ALGORITHMS = [
  SshKexAlgorithm.Curve25519Sha256,
  SshKexAlgorithm.Curve25519Sha256Libssh,
  SshKexAlgorithm.StrictClientMarker,
];

const CLIENT_HOST_KEY_ALGORITHMS = [SshHostKeyAlgorithm.Ed25519];

const CLIENT_CIPHER_ALGORITHMS = [
  SshCipherAlgorithm.Aes256Gcm,
  SshCipherAlgorithm.Aes128Gcm,
  SshCipherAlgorithm.Aes256Ctr,
  SshCipherAlgorithm.Aes128Ctr,
];

const CLIENT_MAC_ALGORITHMS = [SshMacAlgorithm.HmacSha256];
const CLIENT_COMPRESSION_ALGORITHMS = ["none"];

const X25519_KEY_LENGTH = 32;
const ED25519_PUBLIC_KEY_LENGTH = 32;
const ED25519_SIGNATURE_LENGTH = 64;

interface ParsedServerKexInit {
  readonly kexAlgorithms: string[];
  readonly hostKeyAlgorithms: string[];
  readonly ciphersC2S: string[];
  readonly ciphersS2C: string[];
  readonly macsC2S: string[];
  readonly macsS2C: string[];
  readonly compressionC2S: string[];
  readonly compressionS2C: string[];
  readonly firstKexPacketFollows: boolean;
}

/**
 * Output of a completed initial SSH-2 key exchange.
 */
export interface SshKexResult {
  readonly sessionId: Uint8Array;
  readonly hostKey: SshHostKeyInfo;
}

/**
 * Orchestrates RFC 4253 / RFC 8731 `curve25519-sha256` key exchange, host key verification,
 * and cipher activation (`SSH_MSG_NEWKEYS`).
 */
export class SshKexNegotiator {
  private readonly transport: PacketTransport;
  private readonly options: SshConnectOptions;

  /**
   * Creates a key exchange negotiator bound to an open packet transport.
   *
   * @param transport - Framed SSH packet transport.
   * @param options - Connection options supplying host key verification policy.
   */
  public constructor(transport: PacketTransport, options: SshConnectOptions) {
    this.transport = transport;
    this.options = options;
  }

  /**
   * Executes the initial SSH-2 key exchange and activates encrypted transport in both directions.
   *
   * @param clientVersion - Client identification banner (without CRLF).
   * @param serverVersion - Server identification banner (without CRLF).
   * @returns Established session identifier and verified server host key metadata.
   */
  public async performInitialKex(
    clientVersion: string,
    serverVersion: string
  ): Promise<SshKexResult> {
    const clientKexInitPayload = buildClientKexInitPayload();
    await this.transport.sendPacket(clientKexInitPayload);

    const serverKexInitPayload = await this.readExpectedPacket(
      SshMessageType.KexInit,
      false
    );
    const serverKex = parseServerKexInit(serverKexInitPayload);
    const strictKex = serverKex.kexAlgorithms.includes(
      SshKexAlgorithm.StrictServerMarker
    );

    const negotiated = negotiateAlgorithms(serverKex);
    if (serverKex.firstKexPacketFollows && !isFirstGuessMatch(serverKex, negotiated.kex)) {
      // Discard guessed KEX packet per RFC 4253 section 7.1 when server guess missed.
      await this.transport.readPacket();
    }

    const ephemeralKeyPair = (await crypto.subtle.generateKey(
      { name: "X25519" },
      true,
      ["deriveBits"]
    )) as CryptoKeyPair;

    const clientPublicKeyRaw = new Uint8Array(
      (await crypto.subtle.exportKey("raw", ephemeralKeyPair.publicKey)) as ArrayBuffer
    );

    const kexEcdhInit = new BinaryWriter()
      .writeByte(SshMessageType.KexEcdhInit)
      .writeStringBytes(clientPublicKeyRaw)
      .toUint8Array();
    await this.transport.sendPacket(kexEcdhInit);

    const replyPayload = await this.readExpectedPacket(
      SshMessageType.KexEcdhReply,
      strictKex
    );
    const replyReader = new BinaryReader(replyPayload.subarray(1));
    const hostKeyBlob = replyReader.readStringBytes();
    const serverPublicKeyRaw = replyReader.readStringBytes();
    const signatureBlob = replyReader.readStringBytes();

    const sharedSecretK = await deriveX25519SharedSecret(
      ephemeralKeyPair.privateKey,
      serverPublicKeyRaw
    );

    const exchangeHashH = await computeExchangeHash({
      clientVersion,
      serverVersion,
      clientKexInitPayload,
      serverKexInitPayload,
      hostKeyBlob,
      clientPublicKeyRaw,
      serverPublicKeyRaw,
      sharedSecretK,
    });

    await verifyEd25519HostSignature(hostKeyBlob, signatureBlob, exchangeHashH);
    const hostKeyInfo = await this.verifyServerHostKeyPolicy(hostKeyBlob);

    const sessionId = exchangeHashH;
    const [sendCipher, receiveCipher] = await Promise.all([
      createPacketCipher(
        negotiated.cipherC2S,
        sharedSecretK,
        exchangeHashH,
        sessionId,
        "c2s"
      ),
      createPacketCipher(
        negotiated.cipherS2C,
        sharedSecretK,
        exchangeHashH,
        sessionId,
        "s2c"
      ),
    ]);

    await this.transport.sendPacket(new Uint8Array([SshMessageType.NewKeys]));
    await this.transport.activateSendCipher(sendCipher, strictKex);

    await this.readExpectedPacket(SshMessageType.NewKeys, strictKex);
    this.transport.activateReceiveCipher(receiveCipher, strictKex);

    return { sessionId, hostKey: hostKeyInfo };
  }

  private async verifyServerHostKeyPolicy(
    hostKeyBlob: Uint8Array
  ): Promise<SshHostKeyInfo> {
    const sha256Fingerprint = await computeHostKeyFingerprint(hostKeyBlob);
    const info: SshHostKeyInfo = {
      algorithm: SshHostKeyAlgorithm.Ed25519,
      keyBlob: new Uint8Array(hostKeyBlob),
      sha256Fingerprint,
    };

    if (this.options.hostKeyFingerprint !== undefined) {
      if (this.options.hostKeyFingerprint !== sha256Fingerprint) {
        await this.transport.sendDisconnect(
          SshDisconnectReason.HostKeyNotVerifiable,
          "Host key fingerprint mismatch"
        );
        throw new SshError(
          SshErrorCode.HostKeyRejected,
          `Host key fingerprint mismatch: expected ${this.options.hostKeyFingerprint}, got ${sha256Fingerprint}`
        );
      }
      return info;
    }

    if (this.options.verifyHostKey !== undefined) {
      const accepted = await this.options.verifyHostKey(info);
      if (!accepted) {
        await this.transport.sendDisconnect(
          SshDisconnectReason.HostKeyNotVerifiable,
          "Host key rejected by callback"
        );
        throw new SshError(
          SshErrorCode.HostKeyRejected,
          `Host key ${sha256Fingerprint} rejected by verifyHostKey callback`
        );
      }
      return info;
    }

    if (this.options.insecureSkipHostKeyVerification === true) {
      return info;
    }

    await this.transport.sendDisconnect(
      SshDisconnectReason.HostKeyNotVerifiable,
      "No host key verification policy configured"
    );
    throw new SshError(
      SshErrorCode.HostKeyRejected,
      "Host key verification required: pass `hostKeyFingerprint`, `verifyHostKey`, or `insecureSkipHostKeyVerification: true`"
    );
  }

  private async readExpectedPacket(
    expectedType: SshMessageType,
    strictKex: boolean
  ): Promise<Uint8Array> {
    while (true) {
      const payload = await this.transport.readPacket();
      const messageType = payload[0] as SshMessageType | undefined;

      if (messageType === expectedType) {
        return payload;
      }

      if (messageType === SshMessageType.Disconnect) {
        throw parseDisconnectError(payload);
      }

      const isSkippable =
        !strictKex &&
        (messageType === SshMessageType.Ignore ||
          messageType === SshMessageType.Debug);

      if (!isSkippable) {
        throw new SshError(
          SshErrorCode.ProtocolError,
          `Unexpected SSH message ${String(messageType)} during key exchange (expected ${expectedType})`
        );
      }
    }
  }
}

function buildClientKexInitPayload(): Uint8Array {
  const cookie = new Uint8Array(16);
  crypto.getRandomValues(cookie);

  return new BinaryWriter()
    .writeByte(SshMessageType.KexInit)
    .writeRawBytes(cookie)
    .writeNameList(CLIENT_KEX_ALGORITHMS)
    .writeNameList(CLIENT_HOST_KEY_ALGORITHMS)
    .writeNameList(CLIENT_CIPHER_ALGORITHMS)
    .writeNameList(CLIENT_CIPHER_ALGORITHMS)
    .writeNameList(CLIENT_MAC_ALGORITHMS)
    .writeNameList(CLIENT_MAC_ALGORITHMS)
    .writeNameList(CLIENT_COMPRESSION_ALGORITHMS)
    .writeNameList(CLIENT_COMPRESSION_ALGORITHMS)
    .writeNameList([])
    .writeNameList([])
    .writeBoolean(false)
    .writeUint32(0)
    .toUint8Array();
}

function parseServerKexInit(payload: Uint8Array): ParsedServerKexInit {
  const reader = new BinaryReader(payload.subarray(1));
  reader.readBytes(16); // cookie
  const kexAlgorithms = reader.readNameList();
  const hostKeyAlgorithms = reader.readNameList();
  const ciphersC2S = reader.readNameList();
  const ciphersS2C = reader.readNameList();
  const macsC2S = reader.readNameList();
  const macsS2C = reader.readNameList();
  const compressionC2S = reader.readNameList();
  const compressionS2C = reader.readNameList();
  reader.readNameList(); // languages c2s
  reader.readNameList(); // languages s2c
  const firstKexPacketFollows = reader.readBoolean();
  reader.readUint32(); // reserved

  return {
    kexAlgorithms,
    hostKeyAlgorithms,
    ciphersC2S,
    ciphersS2C,
    macsC2S,
    macsS2C,
    compressionC2S,
    compressionS2C,
    firstKexPacketFollows,
  };
}

function negotiateAlgorithms(server: ParsedServerKexInit): {
  kex: SshKexAlgorithm;
  cipherC2S: SshCipherAlgorithm;
  cipherS2C: SshCipherAlgorithm;
} {
  const kex = pickFirstMatch(
    [SshKexAlgorithm.Curve25519Sha256, SshKexAlgorithm.Curve25519Sha256Libssh],
    server.kexAlgorithms,
    "key exchange"
  );
  pickFirstMatch(CLIENT_HOST_KEY_ALGORITHMS, server.hostKeyAlgorithms, "host key");
  const cipherC2S = pickFirstMatch(
    CLIENT_CIPHER_ALGORITHMS,
    server.ciphersC2S,
    "client-to-server cipher"
  );
  const cipherS2C = pickFirstMatch(
    CLIENT_CIPHER_ALGORITHMS,
    server.ciphersS2C,
    "server-to-client cipher"
  );

  // Non-AEAD ciphers require an explicit MAC algorithm negotiation.
  if (!isAeadCipher(cipherC2S)) {
    pickFirstMatch(CLIENT_MAC_ALGORITHMS, server.macsC2S, "client-to-server MAC");
  }
  if (!isAeadCipher(cipherS2C)) {
    pickFirstMatch(CLIENT_MAC_ALGORITHMS, server.macsS2C, "server-to-client MAC");
  }

  pickFirstMatch(
    CLIENT_COMPRESSION_ALGORITHMS,
    server.compressionC2S,
    "client-to-server compression"
  );
  pickFirstMatch(
    CLIENT_COMPRESSION_ALGORITHMS,
    server.compressionS2C,
    "server-to-client compression"
  );

  return { kex, cipherC2S, cipherS2C };
}

function isAeadCipher(cipher: SshCipherAlgorithm): boolean {
  return (
    cipher === SshCipherAlgorithm.Aes256Gcm ||
    cipher === SshCipherAlgorithm.Aes128Gcm
  );
}

function isFirstGuessMatch(
  server: ParsedServerKexInit,
  negotiatedKex: SshKexAlgorithm
): boolean {
  return (
    server.kexAlgorithms[0] === negotiatedKex &&
    server.hostKeyAlgorithms[0] === SshHostKeyAlgorithm.Ed25519
  );
}

function pickFirstMatch<T extends string>(
  clientPreferences: readonly T[],
  serverSupported: readonly string[],
  category: string
): T {
  for (const candidate of clientPreferences) {
    if (serverSupported.includes(candidate)) {
      return candidate;
    }
  }
  throw new SshError(
    SshErrorCode.UnsupportedAlgorithm,
    `No mutually supported ${category} algorithm (server offered: ${serverSupported.join(", ")})`
  );
}

async function deriveX25519SharedSecret(
  clientPrivateKey: CryptoKey,
  serverPublicKeyRaw: Uint8Array
): Promise<Uint8Array> {
  if (serverPublicKeyRaw.byteLength !== X25519_KEY_LENGTH) {
    throw new SshError(
      SshErrorCode.ProtocolError,
      `Invalid server X25519 public key length: ${serverPublicKeyRaw.byteLength}`
    );
  }

  const serverPublicKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(serverPublicKeyRaw),
    { name: "X25519" },
    false,
    []
  );

  const sharedBits = await crypto.subtle.deriveBits(
    { name: "X25519", public: serverPublicKey },
    clientPrivateKey,
    X25519_KEY_LENGTH * 8
  );
  const sharedSecret = new Uint8Array(sharedBits);

  // RFC 8731 section 3.1 requires rejecting an all-zero X25519 shared secret.
  let nonZeroAccumulator = 0;
  for (const byte of sharedSecret) {
    nonZeroAccumulator |= byte;
  }
  if (nonZeroAccumulator === 0) {
    throw new SshError(
      SshErrorCode.ProtocolError,
      "Rejected all-zero X25519 shared secret"
    );
  }

  return sharedSecret;
}

async function computeExchangeHash(params: {
  clientVersion: string;
  serverVersion: string;
  clientKexInitPayload: Uint8Array;
  serverKexInitPayload: Uint8Array;
  hostKeyBlob: Uint8Array;
  clientPublicKeyRaw: Uint8Array;
  serverPublicKeyRaw: Uint8Array;
  sharedSecretK: Uint8Array;
}): Promise<Uint8Array> {
  const hashInput = new BinaryWriter()
    .writeUtf8String(params.clientVersion)
    .writeUtf8String(params.serverVersion)
    .writeStringBytes(params.clientKexInitPayload)
    .writeStringBytes(params.serverKexInitPayload)
    .writeStringBytes(params.hostKeyBlob)
    .writeStringBytes(params.clientPublicKeyRaw)
    .writeStringBytes(params.serverPublicKeyRaw)
    .writeMpint(params.sharedSecretK)
    .toUint8Array();

  return sha256(hashInput);
}

async function verifyEd25519HostSignature(
  hostKeyBlob: Uint8Array,
  signatureBlob: Uint8Array,
  exchangeHashH: Uint8Array
): Promise<void> {
  const keyReader = new BinaryReader(hostKeyBlob);
  const keyAlgorithm = keyReader.readUtf8String();
  const hostPublicKeyRaw = keyReader.readStringBytes();

  if (
    keyAlgorithm !== SshHostKeyAlgorithm.Ed25519 ||
    hostPublicKeyRaw.byteLength !== ED25519_PUBLIC_KEY_LENGTH
  ) {
    throw new SshError(
      SshErrorCode.ProtocolError,
      `Invalid Ed25519 host key blob (algorithm=${keyAlgorithm}, len=${hostPublicKeyRaw.byteLength})`
    );
  }

  const sigReader = new BinaryReader(signatureBlob);
  const sigAlgorithm = sigReader.readUtf8String();
  const signatureRaw = sigReader.readStringBytes();

  if (
    sigAlgorithm !== SshHostKeyAlgorithm.Ed25519 ||
    signatureRaw.byteLength !== ED25519_SIGNATURE_LENGTH
  ) {
    throw new SshError(
      SshErrorCode.ProtocolError,
      `Invalid Ed25519 host signature blob (algorithm=${sigAlgorithm}, len=${signatureRaw.byteLength})`
    );
  }

  const hostCryptoKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(hostPublicKeyRaw),
    { name: "Ed25519" },
    false,
    ["verify"]
  );

  const valid = await crypto.subtle.verify(
    { name: "Ed25519" },
    hostCryptoKey,
    toArrayBuffer(signatureRaw),
    toArrayBuffer(exchangeHashH)
  );

  if (!valid) {
    throw new SshError(
      SshErrorCode.IntegrityError,
      "Server Ed25519 host key exchange signature verification failed"
    );
  }
}

function parseDisconnectError(payload: Uint8Array): SshError {
  const reader = new BinaryReader(payload.subarray(1));
  const reasonCode = reader.readUint32();
  const description = reader.remaining() > 0 ? reader.readUtf8String() : "";
  return new SshError(
    SshErrorCode.Disconnected,
    `Server disconnected during KEX (code ${reasonCode}): ${description}`
  );
}
