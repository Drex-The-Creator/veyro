VEYRO 2.0 STARTER
Files: worker.js (backend), public/index.html (website), schema.sql (database tables), wrangler.jsonc (Cloudflare deployment config).

BEFORE DEPLOYING:
1. Cloudflare Dashboard > D1 > veyro-db. Copy the Database ID.
2. Replace REPLACE_WITH_YOUR_D1_DATABASE_ID in wrangler.jsonc with that exact ID.
3. In the D1 Console, run all of schema.sql.
4. Upload worker.js, schema.sql, wrangler.jsonc, and the public folder (containing index.html) to the ROOT of the GitHub veyro repository. This replaces the old root index.html; remove the old root index.html after verifying public/index.html exists.
5. Keep deploy command as `npx wrangler deploy`. Wrangler reads wrangler.jsonc, deploys worker.js and serves public/index.html as static assets.
6. Do not add a second DB binding in the dashboard; wrangler.jsonc defines DB. If you already added a dashboard DB binding, remove that duplicate before deploying.

MVP features: username/password accounts (no email), public rooms, password-protected rooms, room membership, chat history, polling updates, basic message throttling. Passwords use PBKDF2 hashing; sessions use HttpOnly Secure cookies.
IMPORTANT: This is an early MVP, not ready for a large public launch. It does not yet include message reporting, blocking, owner moderation, password reset, or robust abuse prevention. Do not use real names or personal information in usernames/messages. Use a unique password not reused elsewhere. Never share passwords. Public rooms are visible to room members. Free service limits apply.
