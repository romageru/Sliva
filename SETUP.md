# SlivaWorld Store — backend setup

This branch adds the first secure backend layer for the store: Google sign-in, one account per Google identity, server-side admin checks, a protected admin dashboard, PostgreSQL storage, and an audit log.

## Deploy on Render

1. Create a **PostgreSQL** database in Render.
2. Open the existing SlivaWorld Web Service and set:
   - Build Command: `npm install`
   - Start Command: `npm start`
3. Add the environment variables below in Render → service → Environment:
   - `NODE_ENV=production`
   - `DATABASE_URL` = the Internal Database URL from the Render PostgreSQL database
   - `DATABASE_SSL=true`
   - `SESSION_SECRET` = a long random secret (keep it private)
   - `GOOGLE_CLIENT_ID`
   - `GOOGLE_CLIENT_SECRET`
   - `GOOGLE_CALLBACK_URL=https://YOUR-SERVICE.onrender.com/auth/google/callback`
   - `ADMIN_OWNER_EMAIL` = the owner's Google email
4. In Google Cloud Console, create an OAuth 2.0 Web application client. Add your live site origin to Authorized JavaScript origins and the exact callback URL above to Authorized redirect URIs.
5. Deploy this branch after reviewing it. The server creates the database tables from `schema.sql` on startup.

## Admin access

The email in `ADMIN_OWNER_EMAIL` is the owner and has the only permission to add or remove other admins. A person must sign in with Google once before the owner can add that email as an admin. Other users do not receive the admin link, and every admin API route checks permissions on the server.

## Important current limits

- Real payment processing and Minecraft rank delivery are **not implemented**. The existing checkout remains a demo. Never mark an order as paid from browser code; payment status must come from a verified provider webhook.
- The dashboard displays real PostgreSQL data when orders are added by a trusted payment integration. Until then, it will show zero orders and revenue.
- Google sign-in requires the OAuth credentials and PostgreSQL database above. Do not put secrets in GitHub or send them in chat.
- Multiple Google identities cannot be fully prevented, but each Google identity maps to one store profile and auth requests are rate-limited.
- The admin event log is read-only. It does not expose arbitrary server command execution.
