import assert from "node:assert/strict";
import test from "node:test";
import { BinaryReader } from "../src/binary/BinaryReader.js";
import { BinaryWriter } from "../src/binary/BinaryWriter.js";
import { concatBytes, encodeBase64, toArrayBuffer } from "../src/binary/byteUtils.js";
import { OpenSshEd25519Key } from "../src/crypto/OpenSshEd25519Key.js";
import { SshError } from "../src/types/SshError.js";
import { SshErrorCode } from "../src/types/SshErrorCode.js";

/**
 * Helper that builds a synthetic unencrypted OpenSSH Ed25519 private key PEM from Web Crypto.
 */
async function generateTestOpenSshEd25519Pem(comment = "test@local"): Promise<{
  pem: string;
  publicKeyRaw: Uint8Array;
  publicCryptoKey: CryptoKey;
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

  const publicBlob = new BinaryWriter()
    .writeUtf8String("ssh-ed25519")
    .writeStringBytes(publicKeyRaw)
    .toUint8Array();

  const privateBody = new BinaryWriter()
    .writeUint32(0x11223344)
    .writeUint32(0x11223344)
    .writeUtf8String("ssh-ed25519")
    .writeStringBytes(publicKeyRaw)
    .writeStringBytes(concatBytes([seed, publicKeyRaw]))
    .writeUtf8String(comment)
    .toUint8Array();

  const padLen = (8 - (privateBody.byteLength % 8)) % 8;
  const padding = new Uint8Array(padLen);
  for (let i = 0; i < padLen; i++) {
    padding[i] = i + 1;
  }

  const fullBlob = new BinaryWriter()
    .writeRawBytes(new TextEncoder().encode("openssh-key-v1\0"))
    .writeUtf8String("none")
    .writeUtf8String("none")
    .writeStringBytes(new Uint8Array(0))
    .writeUint32(1)
    .writeStringBytes(publicBlob)
    .writeStringBytes(concatBytes([privateBody, padding]))
    .toUint8Array();

  const pem = [
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    encodeBase64(fullBlob),
    "-----END OPENSSH PRIVATE KEY-----",
  ].join("\n");

  return { pem, publicKeyRaw, publicCryptoKey: pair.publicKey };
}

test("OpenSshEd25519Key parses unencrypted PEM and produces verifiable signatures", async () => {
  const { pem, publicKeyRaw, publicCryptoKey } =
    await generateTestOpenSshEd25519Pem("worker@test");

  const key = await OpenSshEd25519Key.fromPem(pem);
  assert.equal(key.comment, "worker@test");
  assert.deepEqual(key.publicKeyRaw, publicKeyRaw);

  const pubBlobReader = new BinaryReader(key.getPublicKeyBlob());
  assert.equal(pubBlobReader.readUtf8String(), "ssh-ed25519");
  assert.deepEqual(pubBlobReader.readStringBytes(), publicKeyRaw);

  const message = new TextEncoder().encode("ssh-userauth-test-payload");
  const sigBlob = await key.signSshBlob(message);
  const sigReader = new BinaryReader(sigBlob);
  assert.equal(sigReader.readUtf8String(), "ssh-ed25519");
  const rawSig = sigReader.readStringBytes();
  assert.equal(rawSig.byteLength, 64);

  const verified = await crypto.subtle.verify(
    { name: "Ed25519" },
    publicCryptoKey,
    toArrayBuffer(rawSig),
    toArrayBuffer(message)
  );
  assert.equal(verified, true);
});

test("OpenSshEd25519Key rejects non-OpenSSH PEM input", async () => {
  await assert.rejects(
    () => OpenSshEd25519Key.fromPem("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----"),
    (error: unknown) =>
      error instanceof SshError && error.code === SshErrorCode.InvalidKey
  );
});
