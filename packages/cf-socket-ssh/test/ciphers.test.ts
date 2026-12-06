import assert from "node:assert/strict";
import test from "node:test";
import { AesCtrHmacPacketCipher } from "../src/crypto/AesCtrHmacPacketCipher.js";
import { AesGcmPacketCipher } from "../src/crypto/AesGcmPacketCipher.js";
import { PacketCipher, ReadExactBytesFn } from "../src/crypto/PacketCipher.js";
import { PlainPacketCipher } from "../src/crypto/PlainPacketCipher.js";
import { SshError } from "../src/types/SshError.js";
import { SshErrorCode } from "../src/types/SshErrorCode.js";

function makeMemoryReader(bytes: Uint8Array): ReadExactBytesFn {
  let offset = 0;
  return async (count: number) => {
    const slice = bytes.subarray(offset, offset + count);
    offset += count;
    return slice;
  };
}

async function assertMultiPacketRoundTrip(
  encryptor: PacketCipher,
  decryptor: PacketCipher
): Promise<void> {
  for (let len = 1; len <= 36; len++) {
    const payload = new Uint8Array(len);
    crypto.getRandomValues(payload);
    const wire = await encryptor.encryptPacket(payload, len);
    const decoded = await decryptor.decryptPacket(makeMemoryReader(wire), len);
    assert.deepEqual(decoded, payload);
  }
}

test("PlainPacketCipher round-trips payloads across alignment boundaries", async () => {
  await assertMultiPacketRoundTrip(new PlainPacketCipher(), new PlainPacketCipher());
});

test("AesGcmPacketCipher round-trips multiple packets and rejects tampered bytes", async () => {
  const key = new Uint8Array(32);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(key);
  crypto.getRandomValues(iv);

  const enc = await AesGcmPacketCipher.create(key, iv, "encrypt");
  const dec = await AesGcmPacketCipher.create(key, iv, "decrypt");
  await assertMultiPacketRoundTrip(enc, dec);

  const payload = new TextEncoder().encode("tamper-check");
  const wire = await enc.encryptPacket(payload, 99);
  wire[wire.byteLength - 1] = (wire[wire.byteLength - 1] ?? 0) ^ 0xff;

  await assert.rejects(
    () => dec.decryptPacket(makeMemoryReader(wire), 99),
    (error: unknown) =>
      error instanceof SshError && error.code === SshErrorCode.IntegrityError
  );
});

test("AesCtrHmacPacketCipher round-trips multiple packets and enforces MAC integrity", async () => {
  const key = new Uint8Array(32);
  const iv = new Uint8Array(16);
  const macKey = new Uint8Array(32);
  crypto.getRandomValues(key);
  crypto.getRandomValues(iv);
  crypto.getRandomValues(macKey);

  const enc = await AesCtrHmacPacketCipher.create(key, iv, macKey, "encrypt");
  const dec = await AesCtrHmacPacketCipher.create(key, iv, macKey, "decrypt");
  await assertMultiPacketRoundTrip(enc, dec);

  // Wrong sequence number must fail HMAC verification.
  const payload = new TextEncoder().encode("seq-check");
  const wire = await enc.encryptPacket(payload, 100);
  await assert.rejects(
    () => dec.decryptPacket(makeMemoryReader(wire), 101),
    (error: unknown) =>
      error instanceof SshError && error.code === SshErrorCode.IntegrityError
  );
});
