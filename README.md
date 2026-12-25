# GEN-H Network Management

ศูนย์กลางบริหารจัดการเครือข่ายอาสาสร้างสุขภาพ GEN-H

## Production

- Public website: https://gen-h.mywebapp.website/
- Admin / member sign-in: https://gen-h.mywebapp.website/dashboard
- Member registration: https://gen-h.mywebapp.website/register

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

## Implemented in the current deployment

### Public website and member portal
- Responsive bright/light Thai public website with Font Awesome and SweetAlert2.
- Public Home, About, News, Activities, Contact form and member registration.
- PIM nursing student / network school registration with optional profile image in private R2.
- Member login, activity registration, point/hour summary, certificates and active survey submission.
- Role-audience notifications are displayed after login as SweetAlert2 dialogs.

### Authentication and administration
- Login, show/hide password, remember-session safety notice, secure HttpOnly session cookies, idle timeout and login throttling.
- Password change with current-password verification and revocation of other sessions.
- Admin-only user account creation, role assignment and status management for Admin, committee and advisor.
- Member accounts are created through the member registration process and approval workflow.
- Admin dashboard overview, member approval, activity creation/edit/publish/close, and calendar view.
- Notification center: title/body, multiple image/file attachments, role audiences, start/end schedule, draft/publish/archive, preview, per-user read tracking, external URL, internal menu, open image and download file actions.
- Attendance check-in for registered participants by GEN-H ID.
- Hour approval queue and generation of hour requests from checked-in members.
- Point ledger, adjustments and Bronze / Silver / Gold / Platinum levels.
- News management, committee directory, gallery upload/edit/delete, editable surveys and member responses.
- Certificate upload, member-specific or activity-wide distribution, download and delete.
- Document folders and file upload, download, edit metadata and delete.
- Contact inbox, reports and CSV export.

## Database migrations

- `0001_initial.sql` — users, sessions, members, activities, registrations, attendance, hour requests, points, documents, surveys, certificates, committees, contact and audit logs.
- `0002_notifications_and_operations.sql` — notifications, attachments, notification read tracking, gallery metadata and unique hour request index.

The production D1 database has both migrations applied. The notification and gallery tables were verified on D1 after deployment.

## File handling and security notes

- Notification attachments, gallery files and certificates support arbitrary file types up to 20 MB per file.
- Files are stored privately in R2 and downloaded through authenticated routes.
- The first-Admin setup token has been removed from the deployed Worker after account creation.
- The UI prefers locally installed TH Sarabun PSK and uses Sarabun as a web fallback. Add an appropriately licensed webfont asset for consistent typography on every device.
- Worker upload/deployment and client-side JavaScript syntax were verified. Full browser end-to-end testing for every role and workflow is still required before a broad production launch.
