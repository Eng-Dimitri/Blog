const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function decodeBase32Secret(value) {
  if (typeof value !== 'string') throw new Error('TOTP secret must be a Base32 string.');
  const secret = value.replace(/=+$/, '').toUpperCase();
  if (!/^[A-Z2-7]+$/.test(secret)) throw new Error('TOTP secret must be a Base32 string.');

  let buffer = 0;
  let bits = 0;
  const bytes = [];
  for (const character of secret) {
    buffer = (buffer << 5) | alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  if (bytes.length < 20) throw new Error('TOTP secret must contain at least 160 bits.');
  return Uint8Array.from(bytes);
}

export async function totpCode(secret, counter) {
  const key = await crypto.subtle.importKey(
    'raw',
    decodeBase32Secret(secret),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const message = new Uint8Array(8);
  let value = BigInt(counter);
  for (let index = 7; index >= 0; index -= 1) {
    message[index] = Number(value & 0xffn);
    value >>= 8n;
  }

  const digest = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

function constantTimeEqual(left, right) {
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return difference === 0;
}

export async function findTotpCounter(secret, code, now = Date.now()) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;

  const currentCounter = Math.floor(now / 30_000);
  const counters = [currentCounter, currentCounter - 1, currentCounter + 1];
  for (const counter of counters) {
    if (counter < 0) continue;
    const expected = await totpCode(secret, counter);
    if (constantTimeEqual(expected, code)) return counter;
  }
  return null;
}
