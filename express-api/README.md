# Clayton's Express Requests Backend

This service accepts website quote requests, stores them in PostgreSQL, and provides a password-protected owner dashboard at `/owner`.

## Required Render environment variables

- `DATABASE_URL`: Render Postgres internal connection string.
- `ADMIN_PASSWORD`: a strong owner-selected dashboard password. Set directly in the Render Dashboard; do not commit it.
- `SESSION_SECRET`: a long random secret used to sign the owner session cookie.
- `FRONTEND_ORIGIN`: `https://claytons-express-furniture-assembly.onrender.com`
- Optional `PGSSLMODE=require` only when the selected database connection requires SSL.

## Owner dashboard

Open `/owner`, sign in, review requests, contact customers, and update statuses.

Request statuses: new, reviewing, quoted, scheduled, completed, cancelled.

## Important data-retention note

Render Free Postgres expires 30 days after creation. Use it only for testing and upgrade to a paid database before relying on it for ongoing customer records. The API itself does not email customer requests; it writes them to PostgreSQL.
