import assert from "node:assert/strict";
import test from "node:test";
import { BinaryReader } from "../src/binary/BinaryReader.js";
import { BinaryWriter } from "../src/binary/BinaryWriter.js";
import {
  constantTimeEqual,
  decodeBase64,
  encodeBase64,
  incrementBigEndian,
} from "../src/binary/byteUtils.js";
import { SshError } from "../src/types/SshError.js";
import { SshErrorCode } from "../src/types/SshErrorCode.js";

test("BinaryWriter and BinaryReader round-trip primitives and name lists", () => {
  const bytes = new BinaryWriter()
    .writeByte(0x2a)
    .writeBoolean(true)
    .writeBoolean(false)
    .writeUint32(0x12345678)
    .writeUtf8String("ssh-ed25519")
    .writeNameList(["curve25519-sha256", "kex-strict-c-v00@openssh.com"])
    .writeNameList([])
    .toUint8Array();

  const reader = new BinaryReader(bytes);
  assert.equal(reader.readByte(), 0x2a);
  assert.equal(reader.readBoolean(), true);
  assert.equal(reader.readBoolean(), false);
  assert.equal(reader.readUint32(), 0x12345678);
  assert.equal(reader.readUtf8String(), "ssh-ed25519");
  assert.deepEqual(reader.readNameList(), [
    "curve25519-sha256",
    "kex-strict-c-v00@openssh.com",
  ]);
  assert.deepEqual(reader.readNameList(), []);
  assert.equal(reader.remaining(), 0);
});

test("BinaryWriter.writeMpint handles zero, leading zeros, and high-bit sign padding", () => {
  const encoded = new BinaryWriter()
    .writeMpint(new Uint8Array([0x00, 0x00]))
    .writeMpint(new Uint8Array([0x00, 0x09, 0xa3]))
    .writeMpint(new Uint8Array([0x00, 0x80, 0x01]))
    .toUint8Array();

  const reader = new BinaryReader(encoded);
  assert.deepEqual(Array.from(reader.readStringBytes()), []);
  assert.deepEqual(Array.from(reader.readStringBytes()), [0x09, 0xa3]);
  assert.deepEqual(Array.from(reader.readStringBytes()), [0x00, 0x80, 0x01]);
});

test("BinaryReader throws SshError on truncated reads", () => {
  const reader = new BinaryReader(new Uint8Array([0x00, 0x00, 0x00, 0x05, 0x01]));
  assert.throws(
    () => reader.readStringBytes(),
    (error: unknown) =>
      error instanceof SshError && error.code === SshErrorCode.ProtocolError
  );
});

test("incrementBigEndian handles multi-byte carry and prefix preservation", () => {
  const gcmIv = new Uint8Array([
    0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
  ]);
  incrementBigEndian(gcmIv, 4, 1);
  assert.deepEqual(Array.from(gcmIv), [
    0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
  ]);

  // Verify wraparound at 64-bit boundary never mutates the 4-byte fixed prefix.
  const maxIv = new Uint8Array([
    0x11, 0x22, 0x33, 0x44, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  ]);
  incrementBigEndian(maxIv, 4, 1);
  assert.deepEqual(Array.from(maxIv), [
    0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]);
});

test("base64 and constantTimeEqual utilities behave as expected", () => {
  const sample = new Uint8Array([0, 1, 2, 250, 251, 255]);
  const encoded = encodeBase64(sample);
  assert.deepEqual(decodeBase64(encoded), sample);
  assert.equal(encodeBase64(new Uint8Array([1, 2]), true).endsWith("="), false);
  assert.equal(constantTimeEqual(sample, new Uint8Array(sample)), true);
  assert.equal(constantTimeEqual(sample, new Uint8Array([0, 1, 2, 250, 251, 0])), false);
});
