import assert from 'node:assert/strict';
import test from 'node:test';
import worker, { MfaState } from '../src/index.js';
import { totpCode } from '../src/totp.js';

const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const workerOrigin = 'https://worker.example';
const admin = 'Eng-Dimitri';
const accessToken = 'gho_test_access_token';

function stateBinding() {
  let lastCounter = -1;
  return {
    idFromName: () => 'admin',
    get: () => ({
      fetch: async (input, init) => {
        const request = new Request(input, init);
        const { counter } = await request.json();
        if (counter !== null && counter > lastCounter) {
          lastCounter = counter;
          return Response.json({ status: 'ok' });
        }
        return Response.json({ status: 'invalid' });
      },
    }),
  };
}

function environment(login = admin) {
  return {
    GITHUB_CLIENT_ID: 'client-id',
    GITHUB_CLIENT_SECRET: 'client-secret',
    ADMIN_GITHUB_LOGIN: admin,
    ADMIN_TOTP_SECRET: secret,
    ALLOWED_ORIGIN: 'https://blog.alghadier.com',
    MFA_STATE: stateBinding(),
    login,
  };
}

function mockGitHub(t, login = admin) {
  t.mock.method(globalThis, 'fetch', async (input) => {
    const url = String(input);
    if (url === 'https://github.com/login/oauth/access_token') {
      return Response.json({ access_token: accessToken });
    }
    if (url === 'https://api.github.com/user') {
      return Response.json({ login });
    }
    throw new Error(`Unexpected request: ${url}`);
  });
}

async function callback(env) {
  return worker.fetch(
    new Request(`${workerOrigin}/callback?code=oauth-code&state=state-value`, {
      headers: { Cookie: 'oauth_state=state-value' },
    }),
    env
  );
}

function getChallengeCookie(response) {
  return response.headers
    .getSetCookie()
    .find((value) => value.startsWith('mfa_challenge='))
    .split(';')[0];
}

test('requires a valid TOTP before returning the GitHub token', async (t) => {
  mockGitHub(t);
  const env = environment();
  const challenge = await callback(env);
  const body = await challenge.text();
  assert.match(body, /Authenticator code/);
  assert.doesNotMatch(body, new RegExp(accessToken));

  const cookie = getChallengeCookie(challenge);
  const invalid = await worker.fetch(
    new Request(`${workerOrigin}/verify`, {
      method: 'POST',
      headers: {
        Origin: workerOrigin,
        Cookie: cookie,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ code: 'bad' }),
    }),
    env
  );
  assert.match(await invalid.text(), /invalid or has already been used/);

  const currentCounter = Math.floor(Date.now() / 30_000);
  const code = await totpCode(secret, currentCounter);
  const verified = await worker.fetch(
    new Request(`${workerOrigin}/verify`, {
      method: 'POST',
      headers: {
        Origin: workerOrigin,
        Cookie: cookie,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ code }),
    }),
    env
  );
  assert.match(await verified.text(), new RegExp(accessToken));
});

test('denies GitHub accounts other than the configured admin', async (t) => {
  mockGitHub(t, 'another-user');
  const response = await callback(environment());
  assert.equal(response.status, 403);
  assert.equal(response.headers.getSetCookie().some((value) => value.startsWith('mfa_challenge=')), false);
});

test('Durable Object rejects replayed codes and locks repeated failures', async () => {
  const values = new Map();
  const durableObject = new MfaState({
    storage: {
      async get(key) {
        return values.get(key);
      },
      async put(key, value) {
        values.set(key, value);
      },
      async delete(key) {
        values.delete(key);
      },
      async transaction(callback) {
        return callback(this);
      },
    },
  });
  const check = (counter) =>
    durableObject.fetch(
      new Request('https://mfa-state/check', {
        method: 'POST',
        body: JSON.stringify({ counter }),
      })
    );

  assert.deepEqual(await (await check(10)).json(), { status: 'ok' });
  assert.deepEqual(await (await check(10)).json(), { status: 'invalid' });
  for (let attempt = 0; attempt < 4; attempt += 1) {
    await check(null);
  }
  assert.deepEqual(await (await check(11)).json(), { status: 'locked' });
});
