// Minimal GitHub OAuth handler for Sveltia/Decap CMS, running on Cloudflare Workers.

const cookie = (name, value, maxAge) =>
  `${name}=${value}; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=${maxAge}`;

function page(origin, payload) {
  // Sends the result back to the admin page that opened this popup.
  const msg = JSON.stringify(payload);
  return new Response(
    `<!doctype html><html><body><script>
(function () {
  var allowed = ${JSON.stringify(origin)};
  var msg = ${JSON.stringify(msg)};
  function receive(e) {
    if (e.origin !== allowed) return;
    window.opener.postMessage(msg, e.origin);
    window.removeEventListener('message', receive, false);
    window.close();
  }
  window.addEventListener('message', receive, false);
  window.opener.postMessage('authorizing:github', allowed);
})();
</script></body></html>`,
    { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Set-Cookie': cookie('oauth_state', '', 0) } }
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/auth') {
      const state = crypto.randomUUID();
      const params = new URLSearchParams({
        client_id: env.GITHUB_CLIENT_ID,
        redirect_uri: `${url.origin}/callback`,
        scope: 'repo,user',
        state,
      });
      return new Response(null, {
        status: 302,
        headers: {
          Location: `https://github.com/login/oauth/authorize?${params}`,
          'Set-Cookie': cookie('oauth_state', state, 600),
        },
      });
    }

    if (url.pathname === '/callback') {
      const code = url.searchParams.get('code');
      const state = url.searchParams.get('state');
      const saved = (request.headers.get('Cookie') || '').match(/oauth_state=([^;]+)/)?.[1];
      if (!code || !state || state !== saved) {
        return new Response('Login failed: invalid state. Close this window and try again.', { status: 400 });
      }

      const res = await fetch('https://github.com/login/oauth/access_token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          client_id: env.GITHUB_CLIENT_ID,
          client_secret: env.GITHUB_CLIENT_SECRET,
          code,
          redirect_uri: `${url.origin}/callback`,
        }),
      });
      const data = await res.json();

      if (data.error || !data.access_token) {
        return page(env.ALLOWED_ORIGIN, 'authorization:github:error:' + JSON.stringify(data));
      }
      return page(
        env.ALLOWED_ORIGIN,
        'authorization:github:success:' + JSON.stringify({ token: data.access_token, provider: 'github' })
      );
    }

    return new Response('CMS auth worker is running.', { status: 200 });
  },
};
