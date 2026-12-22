# QuickReceipt Global — Release 1.1.0

A refreshed QuickReceipt release with a more visual document-template chooser, clearer English-language interface copy, and safer account handling.

## What's included

- Responsive document editor for desktop and mobile.
- 12 selectable document styles with visual previews:
  Modern Professional, Classic Business, Minimal Clean, Corporate Blue, Elegant Editorial,
  Bold Contrast, Retail / POS, Professional Services, Education, Property & Real Estate,
  Compact Thermal, and Premium Gold.
- Existing receipt, invoice, property, letterhead, school, payment, sales, purchase,
  rent, donation, refund, service, quotation, pro forma invoice, credit/debit note,
  purchase order, delivery note, expense claim and payment voucher workflows retained.
- Existing PostgreSQL schema and API routes retained.
- Password hashes upgraded to Node.js scrypt for new accounts and automatically migrated
  from legacy SHA-256 hashes after a successful login.
- Constant-time comparison for password hashes and session signatures.
- SMTP email support for password reset codes. Production no longer returns reset codes
  in API responses.
- Production startup checks for critical secrets and SMTP configuration.

## Requirements

- Node.js 18 or later
- PostgreSQL database
- Flutterwave credentials for paid plans
- SMTP account for password-reset email

## Environment variables

Set these in your hosting provider's secret/environment-variable settings. Do not commit
real credentials to source control.

Required for production:
- `DATABASE_URL` — PostgreSQL connection string
- `SESSION_SECRET` — random secret, at least 32 characters
- `FLW_WEBHOOK_HASH` — Flutterwave webhook verification hash
- `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`
- `FLW_SECRET_KEY` — required to verify Flutterwave payments
- `FLW_PUBLIC_KEY` — Flutterwave public key used by the frontend

Optional:
- `PORT` (default `3000`)
- `SMTP_PORT` (default `587`)
- `SMTP_SECURE` (`true` or `false`)
- `FLW_MONTHLY_AMOUNT` (default `2500`)
- `FLW_YEARLY_AMOUNT` (default `25000`)
- `FLW_CURRENCY` (default `NGN`)

## Install and run

```bash
npm install
npm run check
npm start
