import assert from "node:assert/strict";
import test from "node:test";
import {
  computeHostKeyFingerprint,
  deriveSshKey,
  sha256,
} from "../src/crypto/KeyDerivation.js";
import { SshKeyDerivationLabel } from "../src/types/SshKeyDerivationLabel.js";

test("deriveSshKey expands beyond single SHA-256 digest cleanly", async () => {
  const sharedSecret = new Uint8Array(32).fill(0xab);
  const exchangeHash = await sha256(new TextEncoder().encode("exchange-hash"));
  const sessionId = exchangeHash;

  const key16 = await deriveSshKey(
    sharedSecret,
    exchangeHash,
    SshKeyDerivationLabel.EncryptionKeyClientToServer,
    sessionId,
    16
  );
  const key48 = await deriveSshKey(
    sharedSecret,
    exchangeHash,
    SshKeyDerivationLabel.EncryptionKeyClientToServer,
    sessionId,
    48
  );

  assert.equal(key16.byteLength, 16);
  assert.equal(key48.byteLength, 48);
  assert.deepEqual(key48.subarray(0, 16), key16);
});

test("computeHostKeyFingerprint formats OpenSSH SHA256 fingerprint without padding", async () => {
  const fp = await computeHostKeyFingerprint(new Uint8Array([1, 2, 3, 4]));
  assert.ok(fp.startsWith("SHA256:"));
  assert.equal(fp.endsWith("="), false);
  // 32-byte SHA-256 base64 without padding is always 43 characters.
  assert.equal(fp.length, "SHA256:".length + 43);
});
