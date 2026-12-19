import assert from 'node:assert/strict';
import test from 'node:test';
import { decodeBase32Secret, findTotpCounter, totpCode } from '../src/totp.js';

const rfc6238Secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

test('computes the six-digit RFC 6238 SHA-1 test vector', async () => {
  assert.equal(await totpCode(rfc6238Secret, 1), '287082');
  assert.equal(await findTotpCounter(rfc6238Secret, '287082', 59_000), 1);
});

test('rejects malformed or undersized Base32 secrets', () => {
  assert.throws(() => decodeBase32Secret('not-a-secret'));
  assert.throws(() => decodeBase32Secret('JBSWY3DPEHPK3PXP'));
});

test('rejects codes outside the six-digit format', async () => {
  assert.equal(await findTotpCounter(rfc6238Secret, '12345', 59_000), null);
});
