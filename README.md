# GEN-H Network Management

ศูนย์กลางบริหารจัดการเครือข่ายอาสาสร้างสุขภาพ GEN-H

## Production

- Public website: https://gen-h.mywebapp.website/
- Admin / member sign-in: https://gen-h.mywebapp.website/dashboard
- First administrator setup: https://gen-h.mywebapp.website/dashboard/setup
- Health endpoint: https://gen-h.mywebapp.website/api/health

## Platform

- Cloudflare Worker: `genh`
- Cloudflare D1: `genh-db`
- Cloudflare R2: `genh-assets`
- GitHub: `shph-watko/GENH`

Worker bindings:
- `DB` — D1 database
- `FILES` — R2 bucket
- `GENH_SETUP_TOKEN` — secret text used only to initialize the first Admin account

Do not commit secrets or credentials to this repository.

## Initial administrator

1. Open `/dashboard/setup`.
2. Enter the one-time bootstrap token provided by the project owner.
3. Create the Admin username, email and a strong password (at least 12 characters).
4. Sign in at `/dashboard`.

The setup endpoint refuses to create a second initial Admin once one exists. Keep the bootstrap token private.

## Local development

Install Wrangler and authenticate with Cloudflare, then run:

```bash
npm install --save-dev wrangler
npx wrangler dev
```

Apply future D1 migrations with:

```bash
npx wrangler d1 migrations apply genh-db --remote
```

Deploy the Worker with:

```bash
npx wrangler deploy
```

The production D1 schema was initialized with `migrations/0001_initial.sql`.

## Included foundation

- Bright, responsive Thai public website using Font Awesome and SweetAlert2.
- Member registration for PIM nursing students and network schools.
- Optional profile photo upload to private R2 storage.
- Login with show/hide password, remember-session warning, secure HttpOnly cookies and logout.
- Password hashing with PBKDF2-SHA-256, login attempt throttling and idle session expiry.
- First-Admin bootstrap flow guarded by a Cloudflare secret.
- Admin dashboard foundation: overview, member approval, activity creation, document folders and private file upload/download.
- D1 schema for members, activities, registrations, check-ins, hour approvals, points, announcements, documents, surveys, certificates, committee directory, contact messages, settings and audit logs.

## Implementation status

The repository currently contains the first deployable system foundation. Several administration modules are represented in the dashboard navigation and have database tables, but their full workflows still need to be implemented and tested in subsequent development: attendance/check-in, hour approval, points/levels, editable surveys, certificates, directory, gallery, calendar, messaging, reports, permission editor and exportable project reports.

## Font

The UI prefers a locally installed `TH Sarabun PSK` font and provides Sarabun as a web fallback. To guarantee the exact licensed TH Sarabun PSK font on every device, add an appropriately licensed webfont asset and configure it through the CSS font-face rule.
