# CLAYTON PREMIÈRE — quote workflow staging

This repository contains the luxury home furniture assembly website and a Node/Express quote-management backend for **staging and end-to-end testing**.

## Included
- Existing website design, prices and estimate calculator.
- Server-side quote validation and PostgreSQL quote storage.
- Private owner dashboard at `/admin`.
- Owner review, approve/decline and Stripe-hosted test invoice workflow.
- Atomic Stripe webhook de-duplication and quote status updates.
- Retryable invoice processing for interrupted Stripe/database operations.
- Health check at `/api/health`.

## Render setup
Create a Node web service with Node 20+, build command `npm install`, start command `npm start`, health check path `/api/health`, and a PostgreSQL database. The small `start.js` bootstrap extracts the compressed, version-controlled deployment files and launches the server.

Set these environment variables in Render only:
- `DATABASE_URL`: Render Postgres **internal** connection string.
- `ADMIN_PASSWORD`: unique, long owner dashboard password (at least 14 characters).
- `SESSION_SECRET`: random secret of at least 32 characters.
- `STRIPE_SECRET_KEY`: Stripe **test-mode** secret key beginning `sk_test_`. This staging backend refuses live keys.
- `STRIPE_WEBHOOK_SECRET`: test-mode webhook signing secret beginning `whsec_`.
- `PUBLIC_BASE_URL`: deployed HTTPS service URL.
- `NODE_ENV=production`.

Configure a Stripe **test-mode** webhook to `https://YOUR-SERVICE/api/stripe/webhook` and subscribe to `invoice.paid` and `invoice.payment_failed`. Never put Stripe credentials in browser code or GitHub.

## Current workflow / limits
1. Customer submits a quote request. It is saved to Postgres; no appointment is confirmed.
2. Owner signs in at `/admin`, reviews the request and approves a final price.
3. The dashboard explicitly asks before sending a Stripe **test** invoice.
4. The quote becomes paid only after a verified `invoice.paid` webhook.
5. Payment does not reserve a calendar slot. Check availability and send a separate appointment confirmation.

Photo uploads, automatic customer/owner email notifications for quote submission, calendar scheduling, automated tests, durable rate limiting, database backups/retention and independent production security review are not included. The current rate limits are in-memory and staging-only. Do not accept real customer requests or switch this staging build to live payments.

## Free Render warning
Free Render resources are suitable for testing only. Free web services may sleep after inactivity and free databases are temporary and have no production backup guarantee. Do not store real customer records or depend on free staging resources for production bookings.
