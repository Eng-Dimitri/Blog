import { randomBytes } from 'node:crypto';

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const bytes = randomBytes(20);
let buffer = 0;
let bits = 0;
let secret = '';

for (const byte of bytes) {
  buffer = (buffer << 8) | byte;
  bits += 8;
  while (bits >= 5) {
    bits -= 5;
    secret += alphabet[(buffer >> bits) & 31];
  }
}
if (bits > 0) secret += alphabet[(buffer << (5 - bits)) & 31];

console.log(secret);
