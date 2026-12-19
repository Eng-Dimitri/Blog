import { decodeBase32Secret, findTotpCounter } from './totp.js';

const CHALLENGE_TTL_SECONDS = 300;
const COOKIE_NAME = 'mfa_challenge';
const textEncoder = new TextEncoder();
const securityHeaders = {
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
};

const cookie = (name, value, maxAge, path = '/') =>
  `${name}=${value}; HttpOnly; Secure; Path=${path}; SameSite=Lax; Max-Age=${maxAge}`;

function getCookie(request, name) {
  const prefix = `${name}=`;
  return (request.headers.get('Cookie') || '')
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(prefix))
    ?.slice(prefix.length);
}

function htmlResponse(html, headers = {}, status = 200) {
  return new Response(html, {
    status,
    headers: {
      ...securityHeaders,
      'Content-Type': 'text/html; charset=utf-8',
      ...headers,
    },
  });
}

function page(origin, payload) {
  const message = JSON.stringify(JSON.stringify(payload)).replace(/</g, '\\u003c');
  const allowedOrigin = JSON.stringify(origin).replace(/</g, '\\u003c');
  return htmlResponse(
    `<!doctype html><html><body><p>Finishing sign-in...</p><script>
(function () {
  var allowed = ${allowedOrigin};
  var msg = ${message};
  if (!window.opener) return;
  function receive(e) {
    if (e.origin !== allowed || e.source !== window.opener) return;
    window.opener.postMessage(msg, e.origin);
    window.removeEventListener('message', receive, false);
    window.close();
  }
  window.addEventListener('message', receive, false);
  window.opener.postMessage('authorizing:github', allowed);
})();
</script></body></html>`,
    {
      'Set-Cookie': cookie('oauth_state', '', 0),
    }
  );
}

function mfaPage(error = '') {
  const message = error ? `<p role="alert">${error}</p>` : '';
  return htmlResponse(
    `<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1"></head><body>
<main><h1>Verify your identity</h1><p>Enter the 6-digit code from your authenticator app.</p>
${message}
<form method="post" action="/verify">
  <label for="code">Authenticator code</label>
  <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required autofocus>
  <button type="submit">Verify and sign in</button>
</form></main></body></html>`
  );
}

function base64UrlEncode(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid challenge');
  const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}

async function sessionKey(secret) {
  const material = await crypto.subtle.importKey('raw', decodeBase32Secret(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: textEncoder.encode('cms-auth-totp-v1'),
      info: textEncoder.encode('oauth-token-challenge'),
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptChallenge(secret, challenge) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    await sessionKey(secret),
    textEncoder.encode(JSON.stringify(challenge))
  );
  return `${base64UrlEncode(iv)}.${base64UrlEncode(new Uint8Array(encrypted))}`;
}

async function decryptChallenge(secret, value) {
  const [encodedIv, encodedCiphertext, extra] = value.split('.');
  if (!encodedIv || !encodedCiphertext || extra !== undefined) throw new Error('Invalid challenge');
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64UrlDecode(encodedIv) },
    await sessionKey(secret),
    base64UrlDecode(encodedCiphertext)
  );
  return JSON.parse(new TextDecoder().decode(decrypted));
}

function challengeCookie(value) {
  return cookie(COOKIE_NAME, value, CHALLENGE_TTL_SECONDS, '/verify');
}

function clearChallengeCookie() {
  return cookie(COOKIE_NAME, '', 0, '/verify');
}

async function verifyTotpAttempt(env, counter) {
  const id = env.MFA_STATE.idFromName('admin');
  const stub = env.MFA_STATE.get(id);
  return stub.fetch('https://mfa-state/check', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ counter }),
  });
}

async function handleCallback(request, url, env) {
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  const savedState = getCookie(request, 'oauth_state');
  if (!code || !state || state !== savedState) {
    return new Response('Login failed: invalid state. Close this window and try again.', {
      status: 400,
      headers: securityHeaders,
    });
  }

  const tokenResponse = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: `${url.origin}/callback`,
    }),
  });
  const tokenData = await tokenResponse.json();
  if (!tokenResponse.ok || tokenData.error || !tokenData.access_token) {
    return page(env.ALLOWED_ORIGIN, 'authorization:github:error:GitHub sign-in failed.');
  }

  const profileResponse = await fetch('https://api.github.com/user', {
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${tokenData.access_token}`,
      'X-GitHub-Api-Version': '2022-11-28',
    },
  });
  if (!profileResponse.ok) {
    return page(env.ALLOWED_ORIGIN, 'authorization:github:error:Could not verify the GitHub account.');
  }
  const profile = await profileResponse.json();
  if (profile.login !== env.ADMIN_GITHUB_LOGIN) {
    return new Response('Access denied.', { status: 403, headers: securityHeaders });
  }

  try {
    decodeBase32Secret(env.ADMIN_TOTP_SECRET);
  } catch {
    return new Response('Admin MFA is not configured correctly.', {
      status: 503,
      headers: securityHeaders,
    });
  }

  const challenge = await encryptChallenge(env.ADMIN_TOTP_SECRET, {
    token: tokenData.access_token,
    login: profile.login,
    issuedAt: Date.now(),
  });
  const response = mfaPage();
  response.headers.append('Set-Cookie', cookie('oauth_state', '', 0));
  response.headers.append('Set-Cookie', challengeCookie(challenge));
  return response;
}

async function handleVerify(request, url, env) {
  if (request.headers.get('Origin') !== url.origin) {
    return new Response('Forbidden.', { status: 403, headers: securityHeaders });
  }

  const encodedChallenge = getCookie(request, COOKIE_NAME);
  if (!encodedChallenge) {
    return mfaPage('Your sign-in expired. Close this window and try again.');
  }

  try {
    decodeBase32Secret(env.ADMIN_TOTP_SECRET);
  } catch {
    return new Response('Admin MFA is not configured correctly.', {
      status: 503,
      headers: securityHeaders,
    });
  }

  let challenge;
  try {
    challenge = await decryptChallenge(env.ADMIN_TOTP_SECRET, encodedChallenge);
  } catch {
    return htmlResponse(
      '<!doctype html><html><body><p>Your sign-in expired. Close this window and try again.</p></body></html>',
      { 'Set-Cookie': clearChallengeCookie() },
      400
    );
  }
  if (
    challenge.login !== env.ADMIN_GITHUB_LOGIN ||
    !Number.isFinite(challenge.issuedAt) ||
    Date.now() - challenge.issuedAt > CHALLENGE_TTL_SECONDS * 1000 ||
    challenge.issuedAt > Date.now() + 30_000
  ) {
    return htmlResponse(
      '<!doctype html><html><body><p>Your sign-in expired. Close this window and try again.</p></body></html>',
      { 'Set-Cookie': clearChallengeCookie() },
      400
    );
  }

  if (!request.headers.get('Content-Type')?.startsWith('application/x-www-form-urlencoded')) {
    return new Response('Invalid form submission.', { status: 400, headers: securityHeaders });
  }
  let form;
  try {
    form = await request.formData();
  } catch {
    return new Response('Invalid form submission.', { status: 400, headers: securityHeaders });
  }
  const code = form.get('code');
  let counter = null;
  try {
    if (typeof code === 'string') counter = await findTotpCounter(env.ADMIN_TOTP_SECRET, code);
  } catch {
    return new Response('Admin MFA is not configured correctly.', {
      status: 503,
      headers: securityHeaders,
    });
  }

  if (!env.MFA_STATE) {
    return new Response('Admin MFA state storage is not configured.', {
      status: 503,
      headers: securityHeaders,
    });
  }
  const attemptResponse = await verifyTotpAttempt(env, counter);
  const attempt = await attemptResponse.json();
  if (attempt.status === 'locked') {
    return mfaPage('Too many incorrect codes. Wait 5 minutes, then try again.');
  }
  if (attempt.status !== 'ok') return mfaPage('That code is invalid or has already been used.');

  const response = page(
    env.ALLOWED_ORIGIN,
    'authorization:github:success:' +
      JSON.stringify({ token: challenge.token, provider: 'github' })
  );
  response.headers.append('Set-Cookie', clearChallengeCookie());
  return response;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/auth') {
      const state = crypto.randomUUID();
      const params = new URLSearchParams({
        client_id: env.GITHUB_CLIENT_ID,
        redirect_uri: `${url.origin}/callback`,
        scope: 'repo,read:user',
        state,
      });
      return new Response(null, {
        status: 302,
        headers: {
          ...securityHeaders,
          Location: `https://github.com/login/oauth/authorize?${params}`,
          'Set-Cookie': cookie('oauth_state', state, 600),
        },
      });
    }

    if (url.pathname === '/callback' && request.method === 'GET') {
      return handleCallback(request, url, env);
    }

    if (url.pathname === '/verify' && request.method === 'POST') {
      return handleVerify(request, url, env);
    }

    if (url.pathname === '/verify') {
      return new Response('Method not allowed.', {
        status: 405,
        headers: { ...securityHeaders, Allow: 'POST' },
      });
    }

    return new Response('CMS auth worker is running.', {
      headers: securityHeaders,
    });
  },
};

export class MfaState {
  constructor(ctx) {
    this.ctx = ctx;
  }

  async fetch(request) {
    if (request.method !== 'POST' || new URL(request.url).pathname !== '/check') {
      return new Response('Not found.', { status: 404 });
    }

    const { counter } = await request.json();
    if (counter !== null && (!Number.isSafeInteger(counter) || counter < 0)) {
      return Response.json({ status: 'invalid' }, { status: 400 });
    }

    const now = Date.now();
    const result = await this.ctx.storage.transaction(async (storage) => {
      const lockedUntil = (await storage.get('lockedUntil')) || 0;
      if (lockedUntil > now) return { status: 'locked' };

      const lastCounter = (await storage.get('lastCounter')) ?? -1;
      if (counter !== null && counter > lastCounter) {
        await storage.put('lastCounter', counter);
        await storage.delete('failedAttempts');
        await storage.delete('lockedUntil');
        return { status: 'ok' };
      }

      const failures = ((await storage.get('failedAttempts')) || 0) + 1;
      if (failures >= 5) {
        await storage.put('lockedUntil', now + 5 * 60 * 1000);
        await storage.delete('failedAttempts');
        return { status: 'locked' };
      }
      await storage.put('failedAttempts', failures);
      return { status: 'invalid' };
    });

    return Response.json(result);
  }
};
