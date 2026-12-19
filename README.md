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
7. Open `/admin` on your site and sign in with GitHub.

## The login Worker

From the `worker/` folder: `npx wrangler deploy`. Then add two secrets:
`npx wrangler secret put GITHUB_CLIENT_ID` and `npx wrangler secret put GITHUB_CLIENT_SECRET`.

GitHub OAuth App (GitHub > Settings > Developer settings > OAuth Apps > New):
- Homepage URL: your site address
- Authorization callback URL: `https://YOUR-WORKER.YOUR-SUBDOMAIN.workers.dev/callback`

## Editing without the CMS

Posts are Markdown files in `src/content/blog/`. Your details are in `src/data/profile.json`.
Run locally with `npm install` then `npm run dev`.
