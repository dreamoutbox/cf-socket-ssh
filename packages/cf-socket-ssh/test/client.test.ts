import assert from "node:assert/strict";
import test from "node:test";
import { BinaryReader } from "../src/binary/BinaryReader.js";
import { BinaryWriter } from "../src/binary/BinaryWriter.js";
import { concatBytes, encodeBase64, toArrayBuffer } from "../src/binary/byteUtils.js";
import {
  computeHostKeyFingerprint,
  createPacketCipher,
  sha256,
} from "../src/crypto/KeyDerivation.js";
import { SshClient } from "../src/protocol/SshClient.js";
import { PacketTransport } from "../src/transport/PacketTransport.js";
import { SshCipherAlgorithm } from "../src/types/SshCipherAlgorithm.js";
import { SshError } from "../src/types/SshError.js";
import { SshErrorCode } from "../src/types/SshErrorCode.js";
import { SshExtendedDataType } from "../src/types/SshExtendedDataType.js";
import { SshHostKeyAlgorithm } from "../src/types/SshHostKeyAlgorithm.js";
import { SshKexAlgorithm } from "../src/types/SshKexAlgorithm.js";
import { SshMessageType } from "../src/types/SshMessageType.js";
import { SshTransport } from "../src/types/SshTransport.js";

function createLoopbackTransports(): {
  clientTransport: SshTransport;
  serverTransport: SshTransport;
} {
  const queueStrategy = { highWaterMark: 64 };
  const clientToServer = new TransformStream<Uint8Array, Uint8Array>(
    undefined,
    queueStrategy,
    queueStrategy
  );
  const serverToClient = new TransformStream<Uint8Array, Uint8Array>(
    undefined,
    queueStrategy,
    queueStrategy
  );

  return {
    clientTransport: {
      readable: serverToClient.readable,
      writable: clientToServer.writable,
      close: async () => undefined,
    },
    serverTransport: {
      readable: clientToServer.readable,
      writable: serverToClient.writable,
      close: async () => undefined,
    },
  };
}

async function generateEd25519Fixture(): Promise<{
  pem: string;
  publicKeyBlob: Uint8Array;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}> {
  const pair = (await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"]
  )) as CryptoKeyPair;

  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const seed = pkcs8.subarray(pkcs8.byteLength - 32);
  const publicKeyRaw = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey)
  );
  const publicKeyBlob = new BinaryWriter()
    .writeUtf8String(SshHostKeyAlgorithm.Ed25519)
    .writeStringBytes(publicKeyRaw)
    .toUint8Array();

  const privateBody = new BinaryWriter()
    .writeUint32(12345)
    .writeUint32(12345)
    .writeUtf8String(SshHostKeyAlgorithm.Ed25519)
    .writeStringBytes(publicKeyRaw)
    .writeStringBytes(concatBytes([seed, publicKeyRaw]))
    .writeUtf8String("fixture@test")
    .toUint8Array();

  const padLen = (8 - (privateBody.byteLength % 8)) % 8;
  const padding = new Uint8Array(padLen);
  for (let i = 0; i < padLen; i++) {
    padding[i] = i + 1;
  }

  const keyFile = new BinaryWriter()
    .writeRawBytes(new TextEncoder().encode("openssh-key-v1\0"))
    .writeUtf8String("none")
    .writeUtf8String("none")
    .writeStringBytes(new Uint8Array(0))
    .writeUint32(1)
    .writeStringBytes(publicKeyBlob)
    .writeStringBytes(concatBytes([privateBody, padding]))
    .toUint8Array();

  const pem = [
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    encodeBase64(keyFile),
    "-----END OPENSSH PRIVATE KEY-----",
  ].join("\n");

  return {
    pem,
    publicKeyBlob,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
  };
}

/**
 * Minimal in-memory SSH-2 server supporting curve25519-sha256, ssh-ed25519, aes256-gcm,
 * publickey auth, and session `exec` requests for deterministic client testing.
 */
async function runMockSshServer(
  serverTransport: SshTransport,
  hostFixture: Awaited<ReturnType<typeof generateEd25519Fixture>>,
  expectedClientPublicKey: CryptoKey
): Promise<void> {
  const pkt = new PacketTransport(serverTransport);
  const serverVersion = "SSH-2.0-mock_ssh_server";
  const clientVersion = await pkt.exchangeVersions(serverVersion);

  const clientKexInit = await pkt.readPacket();
  assert.equal(clientKexInit[0], SshMessageType.KexInit);

  const cookie = new Uint8Array(16);
  crypto.getRandomValues(cookie);
  const serverKexInit = new BinaryWriter()
    .writeByte(SshMessageType.KexInit)
    .writeRawBytes(cookie)
    .writeNameList([
      SshKexAlgorithm.Curve25519Sha256,
      SshKexAlgorithm.StrictServerMarker,
    ])
    .writeNameList([SshHostKeyAlgorithm.Ed25519])
    .writeNameList([SshCipherAlgorithm.Aes256Gcm])
    .writeNameList([SshCipherAlgorithm.Aes256Gcm])
    .writeNameList(["hmac-sha2-256"])
    .writeNameList(["hmac-sha2-256"])
    .writeNameList(["none"])
    .writeNameList(["none"])
    .writeNameList([])
    .writeNameList([])
    .writeBoolean(false)
    .writeUint32(0)
    .toUint8Array();
  await pkt.sendPacket(serverKexInit);

  const kexInitEcdh = await pkt.readPacket();
  assert.equal(kexInitEcdh[0], SshMessageType.KexEcdhInit);
  const clientPubRaw = new BinaryReader(kexInitEcdh.subarray(1)).readStringBytes();

  const serverEphemeral = (await crypto.subtle.generateKey(
    { name: "X25519" },
    true,
    ["deriveBits"]
  )) as CryptoKeyPair;
  const serverPubRaw = new Uint8Array(
    await crypto.subtle.exportKey("raw", serverEphemeral.publicKey)
  );
  const importedClientPub = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(clientPubRaw),
    { name: "X25519" },
    false,
    []
  );
  const sharedSecret = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "X25519", public: importedClientPub },
      serverEphemeral.privateKey,
      256
    )
  );

  const exchangeHash = await sha256(
    new BinaryWriter()
      .writeUtf8String(clientVersion)
      .writeUtf8String(serverVersion)
      .writeStringBytes(clientKexInit)
      .writeStringBytes(serverKexInit)
      .writeStringBytes(hostFixture.publicKeyBlob)
      .writeStringBytes(clientPubRaw)
      .writeStringBytes(serverPubRaw)
      .writeMpint(sharedSecret)
      .toUint8Array()
  );

  const rawHostSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "Ed25519" },
      hostFixture.privateKey,
      toArrayBuffer(exchangeHash)
    )
  );
  const hostSigBlob = new BinaryWriter()
    .writeUtf8String(SshHostKeyAlgorithm.Ed25519)
    .writeStringBytes(rawHostSig)
    .toUint8Array();

  await pkt.sendPacket(
    new BinaryWriter()
      .writeByte(SshMessageType.KexEcdhReply)
      .writeStringBytes(hostFixture.publicKeyBlob)
      .writeStringBytes(serverPubRaw)
      .writeStringBytes(hostSigBlob)
      .toUint8Array()
  );

  // Server sends with s2c keys (encrypt) and receives with c2s keys (decrypt).
  // Use AesGcmPacketCipher directly via createPacketCipher mirror:
  const { AesGcmPacketCipher } = await import("../src/crypto/AesGcmPacketCipher.js");
  const { deriveSshKey } = await import("../src/crypto/KeyDerivation.js");
  const { SshKeyDerivationLabel } = await import(
    "../src/types/SshKeyDerivationLabel.js"
  );

  const serverSendCipher = await AesGcmPacketCipher.create(
    await deriveSshKey(
      sharedSecret,
      exchangeHash,
      SshKeyDerivationLabel.EncryptionKeyServerToClient,
      exchangeHash,
      32
    ),
    await deriveSshKey(
      sharedSecret,
      exchangeHash,
      SshKeyDerivationLabel.InitialIvServerToClient,
      exchangeHash,
      12
    ),
    "encrypt"
  );
  const serverRecvCipher = await AesGcmPacketCipher.create(
    await deriveSshKey(
      sharedSecret,
      exchangeHash,
      SshKeyDerivationLabel.EncryptionKeyClientToServer,
      exchangeHash,
      32
    ),
    await deriveSshKey(
      sharedSecret,
      exchangeHash,
      SshKeyDerivationLabel.InitialIvClientToServer,
      exchangeHash,
      12
    ),
    "decrypt"
  );

  const clientNewKeys = await pkt.readPacket();
  if (clientNewKeys[0] === SshMessageType.Disconnect) {
    await pkt.close();
    return;
  }
  assert.equal(clientNewKeys[0], SshMessageType.NewKeys);
  pkt.activateReceiveCipher(serverRecvCipher, true);

  await pkt.sendPacket(new Uint8Array([SshMessageType.NewKeys]));
  await pkt.activateSendCipher(serverSendCipher, true);

  // Service request -> accept
  const serviceReq = await pkt.readPacket();
  assert.equal(serviceReq[0], SshMessageType.ServiceRequest);
  await pkt.sendPacket(
    new BinaryWriter()
      .writeByte(SshMessageType.ServiceAccept)
      .writeUtf8String("ssh-userauth")
      .toUint8Array()
  );

  // Userauth request -> verify Ed25519 signature -> accept
  const authReq = await pkt.readPacket();
  assert.equal(authReq[0], SshMessageType.UserauthRequest);
  const authReader = new BinaryReader(authReq.subarray(1));
  const username = authReader.readUtf8String();
  const service = authReader.readUtf8String();
  const method = authReader.readUtf8String();
  const hasSig = authReader.readBoolean();
  const keyAlg = authReader.readUtf8String();
  const clientKeyBlob = authReader.readStringBytes();
  const clientSigBlob = authReader.readStringBytes();
  assert.equal(hasSig, true);
  assert.equal(keyAlg, SshHostKeyAlgorithm.Ed25519);

  const signedData = new BinaryWriter()
    .writeStringBytes(exchangeHash)
    .writeByte(SshMessageType.UserauthRequest)
    .writeUtf8String(username)
    .writeUtf8String(service)
    .writeUtf8String(method)
    .writeBoolean(true)
    .writeUtf8String(keyAlg)
    .writeStringBytes(clientKeyBlob)
    .toUint8Array();

  const sigReader = new BinaryReader(clientSigBlob);
  assert.equal(sigReader.readUtf8String(), SshHostKeyAlgorithm.Ed25519);
  const rawSig = sigReader.readStringBytes();
  const sigValid = await crypto.subtle.verify(
    { name: "Ed25519" },
    expectedClientPublicKey,
    toArrayBuffer(rawSig),
    toArrayBuffer(signedData)
  );
  assert.equal(sigValid, true);
  await pkt.sendPacket(new Uint8Array([SshMessageType.UserauthSuccess]));

  // Suppress unused import warning on createPacketCipher
  void createPacketCipher;

  // Channel loop until Disconnect
  while (true) {
    let packet: Uint8Array;
    try {
      packet = await pkt.readPacket();
    } catch {
      break;
    }

    const msgType = packet[0] as SshMessageType;
    const reader = new BinaryReader(packet.subarray(1));

    if (msgType === SshMessageType.Disconnect) {
      break;
    }

    if (msgType === SshMessageType.ChannelOpen) {
      reader.readUtf8String(); // "session"
      const clientChannelId = reader.readUint32();
      await pkt.sendPacket(
        new BinaryWriter()
          .writeByte(SshMessageType.ChannelOpenConfirmation)
          .writeUint32(clientChannelId)
          .writeUint32(7)
          .writeUint32(65536)
          .writeUint32(32768)
          .toUint8Array()
      );
      continue;
    }

    if (msgType === SshMessageType.ChannelRequest) {
      reader.readUint32(); // remote channel (7)
      const reqType = reader.readUtf8String();
      reader.readBoolean(); // wantReply
      const command = reader.readUtf8String();
      assert.equal(reqType, "exec");

      // Send ChannelSuccess, stdout, stderr, exit-status, EOF, Close.
      await pkt.sendPacket(
        new BinaryWriter()
          .writeByte(SshMessageType.ChannelSuccess)
          .writeUint32(0)
          .toUint8Array()
      );
      await pkt.sendPacket(
        new BinaryWriter()
          .writeByte(SshMessageType.ChannelData)
          .writeUint32(0)
          .writeUtf8String(`ran:${command}\n`)
          .toUint8Array()
      );
      await pkt.sendPacket(
        new BinaryWriter()
          .writeByte(SshMessageType.ChannelExtendedData)
          .writeUint32(0)
          .writeUint32(SshExtendedDataType.Stderr)
          .writeUtf8String("warn:demo\n")
          .toUint8Array()
      );
      await pkt.sendPacket(
        new BinaryWriter()
          .writeByte(SshMessageType.ChannelRequest)
          .writeUint32(0)
          .writeUtf8String("exit-status")
          .writeBoolean(false)
          .writeUint32(0)
          .toUint8Array()
      );
      await pkt.sendPacket(
        new BinaryWriter()
          .writeByte(SshMessageType.ChannelEof)
          .writeUint32(0)
          .toUint8Array()
      );
      await pkt.sendPacket(
        new BinaryWriter()
          .writeByte(SshMessageType.ChannelClose)
          .writeUint32(0)
          .toUint8Array()
      );
    }
  }

  await pkt.close();
}

test("SshClient completes full KEX, Ed25519 auth, and exec() over loopback transport", async () => {
  const hostFixture = await generateEd25519Fixture();
  const clientFixture = await generateEd25519Fixture();
  const expectedFingerprint = await computeHostKeyFingerprint(
    hostFixture.publicKeyBlob
  );
  const { clientTransport, serverTransport } = createLoopbackTransports();

  const serverPromise = runMockSshServer(
    serverTransport,
    hostFixture,
    clientFixture.publicKey
  );

  const client = await SshClient.connect({
    host: "mock.local",
    username: "root",
    privateKey: clientFixture.pem,
    hostKeyFingerprint: expectedFingerprint,
    transport: clientTransport,
  });

  assert.equal(client.hostKey.sha256Fingerprint, expectedFingerprint);
  const execResult = await client.exec("uname -a");
  assert.equal(execResult.stdout, "ran:uname -a\n");
  assert.equal(execResult.stderr, "warn:demo\n");
  assert.equal(execResult.exitCode, 0);
  assert.equal(execResult.exitSignal, null);

  await client.close();
  await serverPromise;
});

test("SshClient rejects mismatched host key fingerprint", async () => {
  const hostFixture = await generateEd25519Fixture();
  const clientFixture = await generateEd25519Fixture();
  const { clientTransport, serverTransport } = createLoopbackTransports();

  const serverPromise = runMockSshServer(
    serverTransport,
    hostFixture,
    clientFixture.publicKey
  );

  await assert.rejects(
    () =>
      SshClient.connect({
        host: "mock.local",
        username: "root",
        privateKey: clientFixture.pem,
        hostKeyFingerprint: "SHA256:WRONG_FINGERPRINT",
        transport: clientTransport,
      }),
    (error: unknown) =>
      error instanceof SshError && error.code === SshErrorCode.HostKeyRejected
  );

  await serverPromise;
});
