-- GEN-H extended notifications and operations
CREATE TABLE IF NOT EXISTS notifications (
 id TEXT PRIMARY KEY,
 title TEXT NOT NULL,
 body TEXT NOT NULL,
 button_label TEXT,
 button_type TEXT NOT NULL DEFAULT 'none' CHECK(button_type IN ('none','external','menu','image','file')),
 button_url TEXT,
 menu_target TEXT,
 button_attachment_id TEXT,
 audience_roles TEXT NOT NULL DEFAULT '["admin","committee","advisor","member"]',
 status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published','archived')),
 starts_at INTEGER,
 ends_at INTEGER,
 published_at INTEGER,
 created_by TEXT REFERENCES users(id),
 created_at INTEGER NOT NULL,
 updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notifications_status ON notifications(status, starts_at, ends_at);
CREATE TABLE IF NOT EXISTS notification_attachments (
 id TEXT PRIMARY KEY,
 notification_id TEXT NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
 object_key TEXT NOT NULL UNIQUE,
 file_name TEXT NOT NULL,
 content_type TEXT NOT NULL,
 size_bytes INTEGER NOT NULL,
 attachment_kind TEXT NOT NULL DEFAULT 'file' CHECK(attachment_kind IN ('image','file')),
 uploaded_by TEXT REFERENCES users(id),
 created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notification_attachments_notification ON notification_attachments(notification_id);
CREATE TABLE IF NOT EXISTS notification_reads (
 id TEXT PRIMARY KEY,
 notification_id TEXT NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 read_at INTEGER NOT NULL,
 UNIQUE(notification_id,user_id)
);
CREATE TABLE IF NOT EXISTS gallery_items (
 id TEXT PRIMARY KEY,
 title TEXT NOT NULL,
 description TEXT,
 object_key TEXT NOT NULL UNIQUE,
 file_name TEXT NOT NULL,
 content_type TEXT NOT NULL,
 size_bytes INTEGER NOT NULL,
 activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
 uploaded_by TEXT REFERENCES users(id),
 created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gallery_created ON gallery_items(created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hour_activity_member ON hour_requests(activity_id,member_id);
