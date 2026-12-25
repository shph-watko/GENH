CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, password_salt TEXT NOT NULL, full_name TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('admin','committee','member','advisor')),
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('active','pending','disabled')),
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_login_at INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS members (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
 member_type TEXT NOT NULL CHECK(member_type IN ('student','school')), student_id TEXT,
 institution_name TEXT, genh_id TEXT NOT NULL UNIQUE, phone TEXT NOT NULL, email TEXT NOT NULL,
 year_level TEXT, programme TEXT, grade_level TEXT, photo_key TEXT,
 approval_status TEXT NOT NULL DEFAULT 'pending' CHECK(approval_status IN ('pending','approved','rejected')),
 reviewed_by TEXT REFERENCES users(id), reviewed_at INTEGER, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_members_status ON members(approval_status,created_at);
CREATE TABLE IF NOT EXISTS activities (
 id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT, start_date TEXT, end_date TEXT,
 location TEXT, capacity INTEGER, hours REAL DEFAULT 0, status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published','closed')),
 created_by TEXT REFERENCES users(id), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS activity_registrations (
 id TEXT PRIMARY KEY, activity_id TEXT NOT NULL REFERENCES activities(id) ON DELETE CASCADE,
 member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE, status TEXT NOT NULL DEFAULT 'registered',
 registered_at INTEGER NOT NULL, UNIQUE(activity_id,member_id)
);
CREATE TABLE IF NOT EXISTS checkins (
 id TEXT PRIMARY KEY, activity_id TEXT NOT NULL REFERENCES activities(id) ON DELETE CASCADE,
 member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE, checked_in_by TEXT REFERENCES users(id), checked_in_at INTEGER NOT NULL,
 UNIQUE(activity_id,member_id)
);
CREATE TABLE IF NOT EXISTS hour_requests (
 id TEXT PRIMARY KEY, activity_id TEXT NOT NULL REFERENCES activities(id) ON DELETE CASCADE,
 member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE, hours REAL NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
 submitted_at INTEGER NOT NULL, reviewed_by TEXT REFERENCES users(id), reviewed_at INTEGER, note TEXT
);
CREATE TABLE IF NOT EXISTS point_ledger (
 id TEXT PRIMARY KEY, member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
 points INTEGER NOT NULL, reason TEXT NOT NULL, activity_id TEXT REFERENCES activities(id), created_by TEXT REFERENCES users(id), created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS announcements (
 id TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT, status TEXT NOT NULL DEFAULT 'draft',
 published_at INTEGER, created_by TEXT REFERENCES users(id), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS document_folders (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, parent_id TEXT REFERENCES document_folders(id), created_by TEXT REFERENCES users(id), created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, folder_id TEXT REFERENCES document_folders(id), object_key TEXT NOT NULL UNIQUE,
 file_name TEXT NOT NULL, content_type TEXT, size_bytes INTEGER, uploaded_by TEXT REFERENCES users(id), created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS surveys (
 id TEXT PRIMARY KEY, activity_id TEXT REFERENCES activities(id) ON DELETE CASCADE,
 title TEXT NOT NULL, description TEXT, is_active INTEGER NOT NULL DEFAULT 1, created_by TEXT REFERENCES users(id), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS survey_questions (
 id TEXT PRIMARY KEY, survey_id TEXT NOT NULL REFERENCES surveys(id) ON DELETE CASCADE,
 question_text TEXT NOT NULL, question_type TEXT NOT NULL, options_json TEXT, required INTEGER NOT NULL DEFAULT 0, sort_order INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS survey_responses (
 id TEXT PRIMARY KEY, survey_id TEXT NOT NULL REFERENCES surveys(id) ON DELETE CASCADE,
 member_id TEXT REFERENCES members(id), answers_json TEXT NOT NULL, submitted_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS certificates (
 id TEXT PRIMARY KEY, activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
 member_id TEXT REFERENCES members(id) ON DELETE CASCADE, object_key TEXT NOT NULL, file_name TEXT,
 issued_at INTEGER, uploaded_by TEXT REFERENCES users(id), created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS committees (
 id TEXT PRIMARY KEY, member_id TEXT REFERENCES members(id) ON DELETE SET NULL,
 full_name TEXT NOT NULL, position TEXT NOT NULL, term TEXT, photo_key TEXT, is_active INTEGER NOT NULL DEFAULT 1, sort_order INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS contact_messages (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT, subject TEXT, message TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'unread', created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS system_settings (
 key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id), action TEXT NOT NULL,
 entity_type TEXT, entity_id TEXT, details TEXT, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS login_attempts (
 id TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, locked_until INTEGER, updated_at INTEGER NOT NULL
);