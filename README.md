# GEN-H Network Management

ศูนย์กลางบริหารจัดการเครือข่ายอาสาสร้างสุขภาพ GEN-H

## Production

- Public website: https://gen-h.mywebapp.website/
- Admin / member sign-in: https://gen-h.mywebapp.website/dashboard
- First administrator setup: https://gen-h.mywebapp.website/dashboard/setup
- Health endpoint: https://gen-h.mywebapp.website/api/health

## Platform

- GitHub repository: `shph-watko/GENH`
- Cloudflare Worker: `genh`
- Cloudflare D1: `genh-db`
- Cloudflare R2: `genh-assets`

Worker bindings:
- `DB` — D1 database
- `FILES` — R2 bucket

The one-time `GENH_SETUP_TOKEN` secret was removed after the first active Admin account was created.

## Local development

Install Wrangler and authenticate with Cloudflare:

```bash
npm install --save-dev wrangler
npx wrangler dev
```

Apply D1 migrations:

```bash
npx wrangler d1 migrations apply genh-db --remote
```

Deploy:

```bash
npx wrangler deploy
```

## Implemented system foundation

- Responsive public website using a bright visual style, Font Awesome and SweetAlert2.
- Member registration for PIM nursing students and network schools, with optional profile images in R2.
- Login, show/hide password, remember-session warning, HttpOnly cookies, idle session expiry and login-attempt throttling.
- Admin first-account bootstrap, now disabled by removing the one-time secret after initial setup.
- Admin dashboard with overview, member review, activity creation and document folders / uploads.
- Member portal with activity registration and point/hour summary.
- Password change with current-password verification and invalidation of other active sessions.
- Notification center: create/edit/delete, draft/publish/archive, role audiences, start/end schedule, multiple file and image attachments, SweetAlert2 preview, one-time per-user delivery, external URLs, internal menu links, image display and file download actions. File attachments support arbitrary file types up to 20 MB each.
- Attendance check-in for registered members using GEN-H ID.
- Hour approval queue, including generation of hour requests from checked-in participants.
- Member point ledger with Bronze / Silver / Gold / Platinum levels.
- News management, committee directory, gallery and general media uploads, editable survey titles/details/questions, certificate uploads, contact inbox and CSV member/hour/points reports.
- D1 schema for users, members, activities, registrations, check-ins, hour requests, points, announcements, documents, surveys, certificates, committees, messages, notifications, gallery and audit logs.
- Private R2 file retrieval through authenticated routes.

## Migrations

- `0001_initial.sql` — initial users, members, activities and operations schema.
- `0002_notifications_and_operations.sql` — notification center, attachment, notification read tracking, gallery records and unique hour-request index.

## Notes

- Maximum size for notification attachments, gallery files and certificates is 20 MB per file in the current API.
- The UI prefers locally installed TH Sarabun PSK and uses Sarabun as a web fallback. Add a licensed webfont asset to guarantee identical typography across devices.
- The current iteration establishes the primary workflows. Browser-level end-to-end checks for every role and workflow are still required before a broad production launch.
