# My personal site

Astro site with a blog, a browser-based editor at `/admin`, hosted on Cloudflare, code on GitHub.

## Setup order

1. Create an empty GitHub repo and push this folder to it.
2. Cloudflare dashboard: Workers & Pages > Create > Pages > Connect to Git. Pick the repo.
   Build command `npm run build`, output directory `dist`. Add env var `NODE_VERSION` = `22`.
3. Note your site address (for example `https://my-site.pages.dev`).
4. Deploy the login Worker from the `worker/` folder (see below).
5. Create a GitHub OAuth App and add its keys to the Worker.
6. Fill in the TODO values in `public/admin/config.yml`, `worker/wrangler.toml` and `astro.config.mjs`, then push.
7. Open `/admin` on your site and sign in with GitHub, then enter the TOTP code from your authenticator app.

## The login Worker

The Worker allows only the configured `ADMIN_GITHUB_LOGIN` and requires a separate six-digit TOTP code after GitHub OAuth. Codes can be used once; five failed attempts lock verification for five minutes. Durable Object storage tracks used codes and failed attempts.

From the `worker/` folder, deploy once to create the Worker and Durable Object:

```sh
npx wrangler deploy
```

Generate a TOTP key locally, add it to your authenticator app using its "enter setup key" option, and keep it private:

```sh
node generate-totp-secret.mjs
```

Then add the OAuth credentials and the same TOTP key as Worker secrets:

```sh
npx wrangler secret put GITHUB_CLIENT_ID
npx wrangler secret put GITHUB_CLIENT_SECRET
npx wrangler secret put ADMIN_TOTP_SECRET
```

The TOTP key is not stored in the repository. It encrypts the short-lived OAuth challenge cookie and validates authenticator codes.

GitHub OAuth App (GitHub > Settings > Developer settings > OAuth Apps > New):
- Homepage URL: your site address
- Authorization callback URL: `https://YOUR-WORKER.YOUR-SUBDOMAIN.workers.dev/callback`

The default admin account is configured as `Eng-Dimitri` in `worker/wrangler.toml`.

## Editing without the CMS

Posts are Markdown files in `src/content/blog/`. Your details are in `src/data/profile.json`.
Run locally with `npm install` then `npm run dev`.
