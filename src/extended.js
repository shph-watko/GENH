const json = (d, s = 200, h = {}) => new Response(JSON.stringify(d), {
  status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...h }
});
const uid = () => crypto.randomUUID();
const toHex = b => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, "0")).join("");
const cookieToken = req => {
  const x = (req.headers.get("Cookie") || "").split(";").map(v => v.trim()).find(v => v.startsWith("genh_session="));
  return x ? x.slice("genh_session=".length) : null;
};
const hexBytes = s => Uint8Array.from(String(s).match(/.{2}/g) || [], x => parseInt(x, 16));
const passwordDigest = async (password, saltHex) => {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), { name: "PBKDF2" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: hexBytes(saltHex), iterations: 100000, hash: "SHA-256" }, key, 256);
  return toHex(bits);
};
async function authUser(req, env) {
  const token = cookieToken(req);
  if (!token) return null;
  const tokenHash = toHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  const now = Date.now();
  const user = await env.DB.prepare(
    "SELECT s.id AS sid,s.expires_at,s.last_seen_at,u.id,u.username,u.email,u.full_name,u.role,u.status FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND s.last_seen_at>? AND u.status='active'"
  ).bind(tokenHash, now, now - 3600000).first();
  if (!user) return null;
  await env.DB.prepare("UPDATE sessions SET last_seen_at=? WHERE id=?").bind(now, user.sid).run();
  return user;
}
const body = async req => { try { return await req.json(); } catch { return {}; } };
const rolesAllowed = (raw, role) => {
  try { return JSON.parse(raw || '["admin","committee","advisor","member"]').includes(role); } catch { return false; }
};
const menuTargets = ["overview","members","activities","calendar","checkins","hours","points","documents","news","directory","gallery","surveys","certificates","reports","contact","notifications"];
const allowedRoles = ["admin","committee","advisor","member"];
const safeName = s => String(s || "file").replace(/[\\/\0\r\n]/g, "_").slice(0, 180);
const mime = s => String(s || "application/octet-stream").slice(0, 150);
async function audit(env, user, action, type = null, entity = null, details = null) {
  await env.DB.prepare("INSERT INTO audit_logs(id,user_id,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?,?)")
    .bind(uid(), user?.id || null, action, type, entity, details ? JSON.stringify(details) : null, Date.now()).run();
}
async function readAttachment(env, row, disposition = "inline") {
  const obj = await env.FILES.get(row.object_key);
  if (!obj) return json({ message: "ไม่พบไฟล์ที่จัดเก็บ" }, 404);
  const name = encodeURIComponent(row.file_name || "file");
  return new Response(obj.body, {
    headers: {
      "content-type": row.content_type || "application/octet-stream",
      "content-disposition": disposition + "; filename*=UTF-8''" + name,
      "cache-control": "private, no-store",
      "x-content-type-options": "nosniff"
    }
  });
}
const isImage = contentType => String(contentType || "").toLowerCase().startsWith("image/");

export async function extendedApi(req, env, url) {
  const p = url.pathname, method = req.method;

  // Authenticated password change, with revocation of every other session.
  if (p === "/api/auth/change-password" && method === "POST") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const b = await body(req);
    if (!b.currentPassword || !b.newPassword || b.newPassword.length < 12) return json({ message: "กรุณากรอกรหัสผ่านปัจจุบันและรหัสผ่านใหม่อย่างน้อย 12 ตัวอักษร" }, 400);
    if (b.newPassword !== b.confirmPassword) return json({ message: "รหัสผ่านใหม่และการยืนยันไม่ตรงกัน" }, 400);
    const stored = await env.DB.prepare("SELECT password_hash,password_salt FROM users WHERE id=?").bind(user.id).first();
    if (!stored || await passwordDigest(b.currentPassword, stored.password_salt) !== stored.password_hash) return json({ message: "รหัสผ่านปัจจุบันไม่ถูกต้อง" }, 400);
    if (b.currentPassword === b.newPassword) return json({ message: "กรุณากำหนดรหัสผ่านใหม่ที่แตกต่างจากรหัสผ่านปัจจุบัน" }, 400);
    const salt = toHex(crypto.getRandomValues(new Uint8Array(16)));
    const digest = await passwordDigest(b.newPassword, salt);
    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare("UPDATE users SET password_hash=?,password_salt=?,updated_at=? WHERE id=?").bind(digest, salt, now, user.id),
      env.DB.prepare("DELETE FROM sessions WHERE user_id=? AND id<>?").bind(user.id, user.sid)
    ]);
    await audit(env, user, "password_changed", "user", user.id);
    return json({ message: "เปลี่ยนรหัสผ่านเรียบร้อยแล้ว ระบบได้ออกจากระบบในอุปกรณ์อื่นทั้งหมด" });
  }

  // A user sees each published notification once. The audience is role-based.
  if (p === "/api/notifications/pending" && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const now = Date.now();
    const rows = await env.DB.prepare(
      "SELECT n.* FROM notifications n LEFT JOIN notification_reads r ON r.notification_id=n.id AND r.user_id=? WHERE n.status='published' AND r.id IS NULL AND (n.starts_at IS NULL OR n.starts_at<=?) AND (n.ends_at IS NULL OR n.ends_at>=?) ORDER BY COALESCE(n.published_at,n.created_at) DESC LIMIT 20"
    ).bind(user.id, now, now).all();
    const notifications = [];
    for (const n of rows.results || []) {
      if (!rolesAllowed(n.audience_roles, user.role)) continue;
      const a = await env.DB.prepare("SELECT id,file_name,content_type,size_bytes,attachment_kind FROM notification_attachments WHERE notification_id=? ORDER BY created_at").bind(n.id).all();
      notifications.push({ ...n, attachments: (a.results || []).map(x => ({ ...x, url: "/api/notifications/attachments/" + x.id })) });
    }
    return json({ notifications });
  }
  const readNotice = p.match(/^\/api\/notifications\/([^/]+)\/read$/);
  if (readNotice && method === "POST") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const notice = await env.DB.prepare("SELECT id,audience_roles FROM notifications WHERE id=? AND status='published'").bind(readNotice[1]).first();
    if (!notice || !rolesAllowed(notice.audience_roles, user.role)) return json({ message: "ไม่พบรายการแจ้งเตือน" }, 404);
    await env.DB.prepare("INSERT INTO notification_reads(id,notification_id,user_id,read_at) VALUES(?,?,?,?) ON CONFLICT(notification_id,user_id) DO UPDATE SET read_at=excluded.read_at")
      .bind(uid(), notice.id, user.id, Date.now()).run();
    return json({ message: "บันทึกการอ่านแล้ว" });
  }
  const noticeFile = p.match(/^\/api\/notifications\/attachments\/([^/]+)$/);
  if (noticeFile && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const a = await env.DB.prepare("SELECT a.*,n.status,n.audience_roles,n.starts_at,n.ends_at FROM notification_attachments a JOIN notifications n ON n.id=a.notification_id WHERE a.id=?").bind(noticeFile[1]).first();
    if (!a) return json({ message: "ไม่พบไฟล์แนบ" }, 404);
    const now = Date.now();
    if (user.role !== "admin" && (!rolesAllowed(a.audience_roles, user.role) || a.status !== "published" || (a.starts_at && a.starts_at > now) || (a.ends_at && a.ends_at < now))) return json({ message: "ท่านไม่มีสิทธิ์เข้าถึงไฟล์นี้" }, 403);
    const mode = isImage(a.content_type) ? "inline" : "attachment";
    return readAttachment(env, a, mode);
  }

  if (p.startsWith("/api/admin/notifications")) {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    if (user.role !== "admin") return json({ message: "เฉพาะผู้ดูแลระบบเท่านั้นที่จัดการการแจ้งเตือนได้" }, 403);
    if (p === "/api/admin/notifications" && method === "GET") {
      const rows = await env.DB.prepare("SELECT * FROM notifications ORDER BY created_at DESC LIMIT 200").all();
      const result = [];
      for (const n of rows.results || []) {
        const a = await env.DB.prepare("SELECT id,file_name,content_type,size_bytes,attachment_kind FROM notification_attachments WHERE notification_id=? ORDER BY created_at").bind(n.id).all();
        result.push({ ...n, attachments: a.results || [] });
      }
      return json({ notifications: result });
    }
    if (p === "/api/admin/notifications" && method === "POST") {
      const b = await body(req);
      if (!String(b.title || "").trim() || !String(b.body || "").trim()) return json({ message: "กรุณาระบุหัวข้อและเนื้อหาแจ้งเตือน" }, 400);
      const status = ["draft","published","archived"].includes(b.status) ? b.status : "draft";
      const audience = Array.isArray(b.audienceRoles) ? b.audienceRoles.filter(x => allowedRoles.includes(x)) : allowedRoles;
      const type = ["none","external","menu","image","file"].includes(b.buttonType) ? b.buttonType : "none";
      if (type === "external" && !/^https?:\/\//i.test(String(b.buttonUrl || ""))) return json({ message: "กรุณาระบุลิงก์ภายนอกที่ถูกต้อง" }, 400);
      if (type === "menu" && !menuTargets.includes(b.menuTarget)) return json({ message: "กรุณาเลือกเมนูปลายทาง" }, 400);
      const id = uid(), now = Date.now();
      await env.DB.prepare("INSERT INTO notifications(id,title,body,button_label,button_type,button_url,menu_target,button_attachment_id,audience_roles,status,starts_at,ends_at,published_at,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(id, b.title.trim(), b.body.trim(), b.buttonLabel || null, type, type === "external" ? b.buttonUrl : null, type === "menu" ? b.menuTarget : null, b.buttonAttachmentId || null, JSON.stringify(audience), status, b.startsAt ? Date.parse(b.startsAt) : null, b.endsAt ? Date.parse(b.endsAt) : null, status === "published" ? now : null, user.id, now, now).run();
      await audit(env, user, "notification_created", "notification", id, { status });
      return json({ message: "บันทึกการแจ้งเตือนเรียบร้อยแล้ว", id }, 201);
    }
    const noticeId = p.match(/^\/api\/admin\/notifications\/([^/]+)$/);
    if (noticeId && method === "PATCH") {
      const b = await body(req);
      const old = await env.DB.prepare("SELECT * FROM notifications WHERE id=?").bind(noticeId[1]).first();
      if (!old) return json({ message: "ไม่พบรายการแจ้งเตือน" }, 404);
      const title = String(b.title ?? old.title).trim(), content = String(b.body ?? old.body).trim();
      const type = b.buttonType ?? old.button_type;
      const urlValue = b.buttonUrl ?? old.button_url, menu = b.menuTarget ?? old.menu_target;
      const audience = Array.isArray(b.audienceRoles) ? b.audienceRoles.filter(x => allowedRoles.includes(x)) : JSON.parse(old.audience_roles);
      const status = b.status ?? old.status, now = Date.now();
      if (!title || !content) return json({ message: "กรุณาระบุหัวข้อและเนื้อหาแจ้งเตือน" }, 400);
      if (!["none","external","menu","image","file"].includes(type) || !["draft","published","archived"].includes(status)) return json({ message: "ข้อมูลแจ้งเตือนไม่ถูกต้อง" }, 400);
      if (type === "external" && !/^https?:\/\//i.test(String(urlValue || ""))) return json({ message: "กรุณาระบุลิงก์ภายนอกที่ถูกต้อง" }, 400);
      if (type === "menu" && !menuTargets.includes(menu)) return json({ message: "กรุณาเลือกเมนูปลายทาง" }, 400);
      const attachment = b.buttonAttachmentId ?? old.button_attachment_id;
      if (attachment) {
        const found = await env.DB.prepare("SELECT id FROM notification_attachments WHERE id=? AND notification_id=?").bind(attachment, old.id).first();
        if (!found) return json({ message: "ไม่พบไฟล์ที่เลือกสำหรับปุ่ม" }, 400);
      }
      if (!audience.length) return json({ message: "กรุณาเลือกกลุ่มผู้รับอย่างน้อยหนึ่งกลุ่ม" }, 400);
      await env.DB.prepare("UPDATE notifications SET title=?,body=?,button_label=?,button_type=?,button_url=?,menu_target=?,button_attachment_id=?,audience_roles=?,status=?,starts_at=?,ends_at=?,published_at=?,updated_at=? WHERE id=?")
        .bind(title, content, b.buttonLabel ?? old.button_label, type, type === "external" ? urlValue : null, type === "menu" ? menu : null, attachment, JSON.stringify(audience), status, b.startsAt === undefined ? old.starts_at : (b.startsAt ? Date.parse(b.startsAt) : null), b.endsAt === undefined ? old.ends_at : (b.endsAt ? Date.parse(b.endsAt) : null), status === "published" ? (old.published_at || now) : null, now, old.id).run();
      if (status === "published" && old.status !== "published") await env.DB.prepare("DELETE FROM notification_reads WHERE notification_id=?").bind(old.id).run();
      await audit(env, user, "notification_updated", "notification", old.id, { status });
      return json({ message: "บันทึกการแก้ไขเรียบร้อยแล้ว" });
    }
    if (noticeId && method === "DELETE") {
      const old = await env.DB.prepare("SELECT id FROM notifications WHERE id=?").bind(noticeId[1]).first();
      if (!old) return json({ message: "ไม่พบรายการแจ้งเตือน" }, 404);
      const files = await env.DB.prepare("SELECT object_key FROM notification_attachments WHERE notification_id=?").bind(old.id).all();
      for (const f of files.results || []) await env.FILES.delete(f.object_key);
      await env.DB.prepare("DELETE FROM notifications WHERE id=?").bind(old.id).run();
      await audit(env, user, "notification_deleted", "notification", old.id);
      return json({ message: "ลบรายการแจ้งเตือนเรียบร้อยแล้ว" });
    }
    const attach = p.match(/^\/api\/admin\/notifications\/([^/]+)\/attachments$/);
    if (attach && method === "POST") {
      const notice = await env.DB.prepare("SELECT id FROM notifications WHERE id=?").bind(attach[1]).first();
      if (!notice) return json({ message: "ไม่พบรายการแจ้งเตือน" }, 404);
      const form = await req.formData();
      const files = [...form.getAll("files"), ...form.getAll("file")].filter(f => f && typeof f !== "string" && f.size > 0);
      if (!files.length) return json({ message: "กรุณาเลือกไฟล์ที่ต้องการแนบ" }, 400);
      if (files.some(f => f.size > 20 * 1024 * 1024)) return json({ message: "ไฟล์แต่ละไฟล์ต้องมีขนาดไม่เกิน 20 MB" }, 400);
      const saved = [];
      for (const file of files) {
        const fileId = uid(), name = safeName(file.name), key = "notifications/" + notice.id + "/" + fileId + "/" + name;
        const contentType = mime(file.type);
        await env.FILES.put(key, file.stream(), { httpMetadata: { contentType } });
        try {
          await env.DB.prepare("INSERT INTO notification_attachments(id,notification_id,object_key,file_name,content_type,size_bytes,attachment_kind,uploaded_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)")
            .bind(fileId, notice.id, key, name, contentType, file.size, isImage(contentType) ? "image" : "file", user.id, Date.now()).run();
          saved.push({ id: fileId, fileName: name, contentType, sizeBytes: file.size, kind: isImage(contentType) ? "image" : "file" });
        } catch (e) { await env.FILES.delete(key); throw e; }
      }
      await audit(env, user, "notification_attachment_uploaded", "notification", notice.id, { count: saved.length });
      return json({ message: "แนบไฟล์เรียบร้อยแล้ว", attachments: saved }, 201);
    }
    return json({ message: "ไม่พบรายการที่ร้องขอ" }, 404);
  }

  // User and role administration. Fine-grained menu permissions can be added on top of these roles.
  if (p === "/api/admin/users" && ["GET","POST"].includes(method)) {
    const user = await authUser(req, env);
    if (!user || user.role !== "admin") return json({ message: "เฉพาะผู้ดูแลระบบเท่านั้นที่จัดการบัญชีผู้ใช้ได้" }, 403);
    if (method === "GET") {
      const q = await env.DB.prepare("SELECT id,username,email,full_name,role,status,created_at,last_login_at FROM users ORDER BY created_at DESC LIMIT 500").all();
      return json({ users: q.results || [] });
    }
    const b = await body(req);
    const role = ["admin","committee","member","advisor"].includes(b.role) ? b.role : "member";
    const status = ["active","pending","disabled"].includes(b.status) ? b.status : "pending";
    if (role === "member") return json({ message: "การสร้างบัญชีสมาชิกต้องสมัครผ่านแบบฟอร์มสมาชิก เพื่อเชื่อมโยงข้อมูล GEN-H ID" }, 400);
    if (!String(b.fullName||"").trim() || !String(b.username||"").trim() || !String(b.email||"").trim() || !b.password || b.password.length < 12) return json({ message: "กรุณากรอกชื่อ ชื่อผู้ใช้ อีเมล และรหัสผ่านอย่างน้อย 12 ตัวอักษร" }, 400);
    const x = uid(), salt = toHex(crypto.getRandomValues(new Uint8Array(16))), digest = await passwordDigest(b.password, salt), now = Date.now();
    try {
      await env.DB.prepare("INSERT INTO users(id,username,email,password_hash,password_salt,full_name,role,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
        .bind(x,b.username.trim(),b.email.trim().toLowerCase(),digest,salt,b.fullName.trim(),role,status,now,now).run();
      await audit(env,user,"user_created","user",x,{role,status});
      return json({ message: "สร้างบัญชีผู้ใช้งานเรียบร้อยแล้ว", id: x }, 201);
    } catch (e) { return json({ message: "ไม่สามารถสร้างบัญชีได้ ชื่อผู้ใช้หรืออีเมลอาจถูกใช้งานแล้ว" }, 409); }
  }
  const userItem = p.match(/^\/api\/admin\/users\/([^/]+)$/);
  if (userItem && method === "PATCH") {
    const user = await authUser(req, env);
    if (!user || user.role !== "admin") return json({ message: "เฉพาะผู้ดูแลระบบเท่านั้นที่แก้ไขสิทธิ์ได้" }, 403);
    const b = await body(req), target = await env.DB.prepare("SELECT id,role,status FROM users WHERE id=?").bind(userItem[1]).first();
    if (!target) return json({ message: "ไม่พบบัญชีผู้ใช้งาน" }, 404);
    const role = b.role === undefined ? target.role : b.role;
    const status = b.status === undefined ? target.status : b.status;
    if (!["admin","committee","member","advisor"].includes(role) || !["active","pending","disabled"].includes(status)) return json({ message: "ข้อมูลสิทธิ์หรือสถานะไม่ถูกต้อง" }, 400);
    if (target.id === user.id && (role !== "admin" || status !== "active")) return json({ message: "ไม่สามารถลดสิทธิ์หรือปิดบัญชีผู้ดูแลที่กำลังใช้งานอยู่ได้" }, 400);
    if (target.role === "admin" && target.status === "active" && (role !== "admin" || status !== "active")) {
      const count = await env.DB.prepare("SELECT COUNT(*) n FROM users WHERE role='admin' AND status='active'").first();
      if (count.n <= 1) return json({ message: "ต้องมีบัญชี Admin ที่ใช้งานได้อย่างน้อยหนึ่งบัญชี" }, 409);
    }
    await env.DB.prepare("UPDATE users SET role=?,status=?,updated_at=? WHERE id=?").bind(role,status,Date.now(),target.id).run();
    if (status !== "active" || role !== target.role) await env.DB.prepare("DELETE FROM sessions WHERE user_id=? AND id<>?").bind(target.id,user.sid).run();
    await audit(env,user,"user_role_or_status_changed","user",target.id,{role,status});
    return json({ message: "ปรับสิทธิ์บัญชีผู้ใช้งานเรียบร้อยแล้ว" });
  }

  // Activity editing and publishing controls.
  const activityItem = p.match(/^\/api\/admin\/activities\/([^/]+)$/);
  if (activityItem && ["PATCH","DELETE"].includes(method)) {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการกิจกรรม" }, 403);
    const old = await env.DB.prepare("SELECT * FROM activities WHERE id=?").bind(activityItem[1]).first();
    if (!old) return json({ message: "ไม่พบกิจกรรม" }, 404);
    if (method === "DELETE") {
      if (user.role !== "admin") return json({ message: "เฉพาะผู้ดูแลระบบเท่านั้นที่ลบกิจกรรมได้" }, 403);
      await env.DB.prepare("DELETE FROM activities WHERE id=?").bind(old.id).run();
      await audit(env,user,"activity_deleted","activity",old.id);
      return json({ message: "ลบกิจกรรมเรียบร้อยแล้ว" });
    }
    const b = await body(req), status = b.status ?? old.status;
    if (!["draft","published","closed"].includes(status)) return json({ message: "สถานะกิจกรรมไม่ถูกต้อง" }, 400);
    await env.DB.prepare("UPDATE activities SET title=?,description=?,start_date=?,end_date=?,location=?,capacity=?,hours=?,status=?,updated_at=? WHERE id=?")
      .bind(b.title ?? old.title,b.description ?? old.description,b.startDate ?? old.start_date,b.endDate ?? old.end_date,b.location ?? old.location,b.capacity === undefined ? old.capacity : (b.capacity === "" ? null : Number(b.capacity)),b.hours === undefined ? old.hours : Number(b.hours),status,Date.now(),old.id).run();
    await audit(env,user,"activity_updated","activity",old.id,{status});
    return json({ message: "บันทึกข้อมูลกิจกรรมเรียบร้อยแล้ว" });
  }

  // Document file metadata management.
  const docItem = p.match(/^\/api\/admin\/documents\/([^/]+)$/);
  if (docItem && ["PATCH","DELETE"].includes(method)) {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการเอกสาร" }, 403);
    const row = await env.DB.prepare("SELECT * FROM documents WHERE id=?").bind(docItem[1]).first();
    if (!row) return json({ message: "ไม่พบเอกสาร" }, 404);
    if (method === "DELETE") {
      if (user.role !== "admin") return json({ message: "เฉพาะผู้ดูแลระบบเท่านั้นที่ลบเอกสารได้" }, 403);
      await env.FILES.delete(row.object_key);
      await env.DB.prepare("DELETE FROM documents WHERE id=?").bind(row.id).run();
      await audit(env,user,"document_deleted","document",row.id);
      return json({ message: "ลบเอกสารเรียบร้อยแล้ว" });
    }
    const b = await body(req);
    if (b.folderId) {
      const folder = await env.DB.prepare("SELECT id FROM document_folders WHERE id=?").bind(b.folderId).first();
      if (!folder) return json({ message: "ไม่พบโฟลเดอร์ที่เลือก" }, 404);
    }
    await env.DB.prepare("UPDATE documents SET name=?,file_name=?,folder_id=? WHERE id=?")
      .bind(b.fileName ?? row.file_name,b.fileName ?? row.file_name,b.folderId === undefined ? row.folder_id : (b.folderId || null),row.id).run();
    return json({ message: "แก้ไขข้อมูลเอกสารเรียบร้อยแล้ว" });
  }

  // Check-in management
  if (p === "/api/admin/checkins" || p.startsWith("/api/admin/checkins/")) {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    if (!["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการการเช็กชื่อ" }, 403);
    if (p === "/api/admin/checkins" && method === "GET") {
      const activityId = url.searchParams.get("activity_id");
      if (!activityId) return json({ message: "กรุณาเลือกกิจกรรม" }, 400);
      const rows = await env.DB.prepare("SELECT m.id AS member_id,m.genh_id,m.member_type,u.full_name,m.institution_name,m.student_id,r.registered_at,c.checked_in_at FROM activity_registrations r JOIN members m ON m.id=r.member_id JOIN users u ON u.id=m.user_id LEFT JOIN checkins c ON c.activity_id=r.activity_id AND c.member_id=r.member_id WHERE r.activity_id=? ORDER BY u.full_name")
        .bind(activityId).all();
      return json({ members: rows.results || [] });
    }
    if (p === "/api/admin/checkins" && method === "POST") {
      const b = await body(req);
      if (!b.activityId || !b.genhId) return json({ message: "กรุณาเลือกกิจกรรมและระบุ GEN-H ID" }, 400);
      const member = await env.DB.prepare("SELECT id FROM members WHERE genh_id=? AND approval_status='approved'").bind(String(b.genhId).trim()).first();
      if (!member) return json({ message: "ไม่พบสมาชิกที่ได้รับอนุมัติด้วย GEN-H ID นี้" }, 404);
      const registration = await env.DB.prepare("SELECT id FROM activity_registrations WHERE activity_id=? AND member_id=?").bind(b.activityId, member.id).first();
      if (!registration) return json({ message: "สมาชิกยังไม่ได้สมัครกิจกรรมนี้" }, 400);
      try {
        await env.DB.prepare("INSERT INTO checkins(id,activity_id,member_id,checked_in_by,checked_in_at) VALUES(?,?,?,?,?)").bind(uid(), b.activityId, member.id, user.id, Date.now()).run();
        await audit(env, user, "member_checked_in", "activity", b.activityId, { memberId: member.id });
        return json({ message: "เช็กชื่อเรียบร้อยแล้ว" }, 201);
      } catch { return json({ message: "สมาชิกได้รับการเช็กชื่อในกิจกรรมนี้แล้ว" }, 409); }
    }
  }

  // Activity hour approval and point ledger
  if (p === "/api/admin/hours" && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    if (user.role === "member") return json({ message: "ท่านไม่มีสิทธิ์เข้าถึงข้อมูลนี้" }, 403);
    const status = url.searchParams.get("status") || "all";
    const q = status === "all"
      ? await env.DB.prepare("SELECT h.*,a.title AS activity_title,m.genh_id,u.full_name FROM hour_requests h JOIN activities a ON a.id=h.activity_id JOIN members m ON m.id=h.member_id JOIN users u ON u.id=(SELECT user_id FROM members WHERE id=m.id) ORDER BY h.submitted_at DESC LIMIT 500").all()
      : await env.DB.prepare("SELECT h.*,a.title AS activity_title,m.genh_id,u.full_name FROM hour_requests h JOIN activities a ON a.id=h.activity_id JOIN members m ON m.id=h.member_id JOIN users u ON u.id=m.user_id WHERE h.status=? ORDER BY h.submitted_at DESC LIMIT 500").bind(status).all();
    return json({ requests: q.results || [] });
  }
  if (p === "/api/admin/hours/generate" && method === "POST") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    if (!["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์สร้างรายการชั่วโมง" }, 403);
    const b = await body(req);
    const activity = await env.DB.prepare("SELECT id,hours FROM activities WHERE id=?").bind(b.activityId).first();
    if (!activity) return json({ message: "ไม่พบกิจกรรม" }, 404);
    const q = await env.DB.prepare("INSERT INTO hour_requests(id,activity_id,member_id,hours,status,submitted_at) SELECT lower(hex(randomblob(16))),c.activity_id,c.member_id,?, 'pending', ? FROM checkins c WHERE c.activity_id=? AND NOT EXISTS (SELECT 1 FROM hour_requests h WHERE h.activity_id=c.activity_id AND h.member_id=c.member_id)")
      .bind(activity.hours || 0, Date.now(), activity.id).run();
    return json({ message: "สร้างรายการชั่วโมงจากผู้เข้าร่วมที่เช็กชื่อแล้ว", count: q.meta?.changes || 0 });
  }
  const hourReview = p.match(/^\/api\/admin\/hours\/([^/]+)$/);
  if (hourReview && method === "PATCH") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    if (!["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์อนุมัติชั่วโมง" }, 403);
    const b = await body(req);
    if (!["approved","rejected","pending"].includes(b.status)) return json({ message: "สถานะไม่ถูกต้อง" }, 400);
    const q = await env.DB.prepare("UPDATE hour_requests SET status=?,reviewed_by=?,reviewed_at=?,note=? WHERE id=?").bind(b.status, user.id, Date.now(), b.note || null, hourReview[1]).run();
    if (!(q.meta?.changes || 0)) return json({ message: "ไม่พบรายการชั่วโมง" }, 404);
    return json({ message: "บันทึกผลการพิจารณาเรียบร้อยแล้ว" });
  }

  if (p === "/api/admin/points" && (method === "GET" || method === "POST")) {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    if (!["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการคะแนน" }, 403);
    if (method === "GET") {
      const q = await env.DB.prepare("SELECT m.id AS member_id,m.genh_id,u.full_name,COALESCE(SUM(l.points),0) AS points FROM members m JOIN users u ON u.id=m.user_id LEFT JOIN point_ledger l ON l.member_id=m.id GROUP BY m.id ORDER BY points DESC,u.full_name").all();
      return json({ members: (q.results || []).map(x => ({ ...x, level: x.points >= 500 ? "Platinum" : x.points >= 250 ? "Gold" : x.points >= 100 ? "Silver" : "Bronze" })) });
    }
    const b = await body(req);
    const points = Number(b.points);
    if (!b.memberId || !Number.isInteger(points) || points === 0 || Math.abs(points) > 10000 || !String(b.reason || "").trim()) return json({ message: "กรุณาระบุสมาชิก คะแนน และเหตุผลให้ถูกต้อง" }, 400);
    await env.DB.prepare("INSERT INTO point_ledger(id,member_id,points,reason,activity_id,created_by,created_at) VALUES(?,?,?,?,?,?,?)").bind(uid(), b.memberId, points, String(b.reason).trim(), b.activityId || null, user.id, Date.now()).run();
    await audit(env, user, "member_points_adjusted", "member", b.memberId, { points, reason: b.reason });
    return json({ message: "บันทึกคะแนนเรียบร้อยแล้ว" }, 201);
  }

  // News CRUD
  if (p === "/api/admin/news" && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const q = await env.DB.prepare("SELECT * FROM announcements ORDER BY created_at DESC LIMIT 300").all();
    return json({ news: q.results || [] });
  }
  if (p === "/api/admin/news" && method === "POST") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการข่าวประชาสัมพันธ์" }, 403);
    const b = await body(req);
    if (!String(b.title || "").trim()) return json({ message: "กรุณาระบุหัวข้อข่าว" }, 400);
    const n = Date.now(), state = b.status === "published" ? "published" : "draft", id = uid();
    await env.DB.prepare("INSERT INTO announcements(id,title,body,status,published_at,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)").bind(id, b.title.trim(), b.body || "", state, state === "published" ? n : null, user.id, n, n).run();
    return json({ message: "บันทึกข่าวเรียบร้อยแล้ว", id }, 201);
  }
  const newsItem = p.match(/^\/api\/admin\/news\/([^/]+)$/);
  if (newsItem && ["PATCH","DELETE"].includes(method)) {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการข่าวประชาสัมพันธ์" }, 403);
    if (method === "DELETE") { await env.DB.prepare("DELETE FROM announcements WHERE id=?").bind(newsItem[1]).run(); return json({ message: "ลบข่าวเรียบร้อยแล้ว" }); }
    const b = await body(req), old = await env.DB.prepare("SELECT * FROM announcements WHERE id=?").bind(newsItem[1]).first();
    if (!old) return json({ message: "ไม่พบข่าวประชาสัมพันธ์" }, 404);
    const state = b.status || old.status, now = Date.now();
    await env.DB.prepare("UPDATE announcements SET title=?,body=?,status=?,published_at=?,updated_at=? WHERE id=?").bind(b.title ?? old.title, b.body ?? old.body, state, state === "published" ? (old.published_at || now) : null, now, old.id).run();
    return json({ message: "บันทึกข่าวเรียบร้อยแล้ว" });
  }

  // Public contact form and admin inbox.
  if (p === "/api/public/contact" && method === "POST") {
    const b = await body(req);
    if (!String(b.name || "").trim() || !String(b.message || "").trim()) return json({ message: "กรุณาระบุชื่อและข้อความ" }, 400);
    await env.DB.prepare("INSERT INTO contact_messages(id,name,email,subject,message,status,created_at) VALUES(?,?,?,?,?,'unread',?)").bind(uid(), b.name.trim(), b.email || null, b.subject || null, b.message.trim(), Date.now()).run();
    return json({ message: "ส่งข้อความถึงเครือข่ายเรียบร้อยแล้ว" }, 201);
  }
  if (p === "/api/admin/contact" && method === "GET") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee","advisor"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์เข้าถึงข้อความ" }, 403);
    const q = await env.DB.prepare("SELECT * FROM contact_messages ORDER BY created_at DESC LIMIT 300").all();
    return json({ messages: q.results || [] });
  }
  const contactItem = p.match(/^\/api\/admin\/contact\/([^/]+)$/);
  if (contactItem && method === "PATCH") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee","advisor"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์เข้าถึงข้อความ" }, 403);
    const b = await body(req);
    await env.DB.prepare("UPDATE contact_messages SET status=? WHERE id=?").bind(b.status === "resolved" ? "resolved" : "read", contactItem[1]).run();
    return json({ message: "ปรับสถานะข้อความแล้ว" });
  }

  // Committee directory CRUD.
  if (p === "/api/admin/directory" && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const q = await env.DB.prepare("SELECT * FROM committees ORDER BY sort_order,full_name").all();
    return json({ members: q.results || [] });
  }
  if (p === "/api/admin/directory" && method === "POST") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการทำเนียบ" }, 403);
    const b = await body(req);
    if (!String(b.fullName || "").trim() || !String(b.position || "").trim()) return json({ message: "กรุณาระบุชื่อและตำแหน่ง" }, 400);
    const x = uid();
    await env.DB.prepare("INSERT INTO committees(id,member_id,full_name,position,term,is_active,sort_order) VALUES(?,?,?,?,?,1,?)").bind(x, b.memberId || null, b.fullName.trim(), b.position.trim(), b.term || null, Number(b.sortOrder || 0)).run();
    return json({ message: "เพิ่มข้อมูลทำเนียบเรียบร้อยแล้ว", id: x }, 201);
  }
  const directoryItem = p.match(/^\/api\/admin\/directory\/([^/]+)$/);
  if (directoryItem && ["PATCH","DELETE"].includes(method)) {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการทำเนียบ" }, 403);
    if (method === "DELETE") { await env.DB.prepare("DELETE FROM committees WHERE id=?").bind(directoryItem[1]).run(); return json({ message: "ลบข้อมูลเรียบร้อยแล้ว" }); }
    const b = await body(req);
    await env.DB.prepare("UPDATE committees SET full_name=COALESCE(?,full_name),position=COALESCE(?,position),term=COALESCE(?,term),is_active=COALESCE(?,is_active),sort_order=COALESCE(?,sort_order) WHERE id=?").bind(b.fullName ?? null,b.position ?? null,b.term ?? null,b.isActive ?? null,b.sortOrder ?? null,directoryItem[1]).run();
    return json({ message: "บันทึกข้อมูลเรียบร้อยแล้ว" });
  }

  // Gallery accepts arbitrary file types; images are previewable.
  if (p === "/api/admin/gallery" && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const q = await env.DB.prepare("SELECT * FROM gallery_items ORDER BY created_at DESC LIMIT 300").all();
    return json({ items: (q.results || []).map(x => ({ ...x, url: "/api/admin/gallery/" + x.id + "/file" })) });
  }
  if (p === "/api/admin/gallery" && method === "POST") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการคลังภาพ" }, 403);
    const form = await req.formData(), file = form.get("file");
    if (!file || typeof file === "string") return json({ message: "กรุณาเลือกไฟล์" }, 400);
    if (file.size > 20 * 1024 * 1024) return json({ message: "ไฟล์ต้องมีขนาดไม่เกิน 20 MB" }, 400);
    const x = uid(), key = "gallery/" + x + "/" + safeName(file.name), contentType = mime(file.type);
    await env.FILES.put(key, file.stream(), { httpMetadata: { contentType } });
    await env.DB.prepare("INSERT INTO gallery_items(id,title,description,object_key,file_name,content_type,size_bytes,activity_id,uploaded_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
      .bind(x, form.get("title") || file.name, form.get("description") || null, key, safeName(file.name), contentType, file.size, form.get("activity_id") || null, user.id, Date.now()).run();
    return json({ message: "เพิ่มผลงานเรียบร้อยแล้ว", id: x }, 201);
  }
  const galleryFile = p.match(/^\/api\/admin\/gallery\/([^/]+)\/file$/);
  if (galleryFile && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const row = await env.DB.prepare("SELECT * FROM gallery_items WHERE id=?").bind(galleryFile[1]).first();
    if (!row) return json({ message: "ไม่พบไฟล์" }, 404);
    return readAttachment(env, row, isImage(row.content_type) ? "inline" : "attachment");
  }
  const galleryEdit = p.match(/^\/api\/admin\/gallery\/([^/]+)$/);
  if (galleryEdit && method === "PATCH") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์แก้ไขผลงาน" }, 403);
    const b = await body(req);
    await env.DB.prepare("UPDATE gallery_items SET title=COALESCE(?,title),description=COALESCE(?,description) WHERE id=?").bind(b.title ?? null,b.description ?? null,galleryEdit[1]).run();
    return json({ message: "แก้ไขข้อมูลผลงานเรียบร้อยแล้ว" });
  }
  const galleryDelete = p.match(/^\/api\/admin\/gallery\/([^/]+)$/);
  if (galleryDelete && method === "DELETE") {
    const user = await authUser(req, env);
    if (!user || user.role !== "admin") return json({ message: "เฉพาะผู้ดูแลระบบเท่านั้นที่ลบไฟล์ได้" }, 403);
    const row = await env.DB.prepare("SELECT object_key FROM gallery_items WHERE id=?").bind(galleryDelete[1]).first();
    if (!row) return json({ message: "ไม่พบรายการ" }, 404);
    await env.FILES.delete(row.object_key);
    await env.DB.prepare("DELETE FROM gallery_items WHERE id=?").bind(galleryDelete[1]).run();
    return json({ message: "ลบรายการเรียบร้อยแล้ว" });
  }

  // Survey editor and member response submission.
  if (p === "/api/admin/surveys" && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const q = await env.DB.prepare("SELECT s.*,a.title AS activity_title FROM surveys s LEFT JOIN activities a ON a.id=s.activity_id ORDER BY s.created_at DESC").all();
    const surveys = [];
    for (const s of q.results || []) {
      const qs = await env.DB.prepare("SELECT * FROM survey_questions WHERE survey_id=? ORDER BY sort_order").bind(s.id).all();
      surveys.push({ ...s, questions: qs.results || [] });
    }
    return json({ surveys });
  }
  if (p === "/api/admin/surveys" && method === "POST") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการแบบประเมิน" }, 403);
    const b = await body(req);
    if (!String(b.title || "").trim()) return json({ message: "กรุณาระบุชื่อแบบประเมิน" }, 400);
    const x = uid(), now = Date.now();
    await env.DB.prepare("INSERT INTO surveys(id,activity_id,title,description,is_active,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)").bind(x,b.activityId||null,b.title.trim(),b.description||null,b.isActive===false?0:1,user.id,now,now).run();
    for (let i=0;i<(b.questions||[]).length;i++) {
      const q = b.questions[i];
      if (!String(q.text||"").trim()) continue;
      await env.DB.prepare("INSERT INTO survey_questions(id,survey_id,question_text,question_type,options_json,required,sort_order) VALUES(?,?,?,?,?,?,?)")
        .bind(uid(),x,q.text.trim(),["text","rating","choice"].includes(q.type)?q.type:"text",q.options?JSON.stringify(q.options):null,q.required?1:0,i).run();
    }
    return json({ message: "สร้างแบบประเมินเรียบร้อยแล้ว", id: x }, 201);
  }
  const surveyItem = p.match(/^\/api\/admin\/surveys\/([^/]+)$/);
  if (surveyItem && method === "PATCH") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการแบบประเมิน" }, 403);
    const b = await body(req), old = await env.DB.prepare("SELECT * FROM surveys WHERE id=?").bind(surveyItem[1]).first();
    if (!old) return json({ message: "ไม่พบแบบประเมิน" }, 404);
    await env.DB.prepare("UPDATE surveys SET title=?,description=?,activity_id=?,is_active=?,updated_at=? WHERE id=?").bind(b.title ?? old.title,b.description ?? old.description,b.activityId ?? old.activity_id,b.isActive === undefined ? old.is_active : (b.isActive?1:0),Date.now(),old.id).run();
    if (Array.isArray(b.questions)) {
      await env.DB.prepare("DELETE FROM survey_questions WHERE survey_id=?").bind(old.id).run();
      for (let i=0;i<b.questions.length;i++) {
        const q=b.questions[i]; if (!String(q.text||"").trim()) continue;
        await env.DB.prepare("INSERT INTO survey_questions(id,survey_id,question_text,question_type,options_json,required,sort_order) VALUES(?,?,?,?,?,?,?)").bind(uid(),old.id,q.text.trim(),["text","rating","choice"].includes(q.type)?q.type:"text",q.options?JSON.stringify(q.options):null,q.required?1:0,i).run();
      }
    }
    return json({ message: "บันทึกแบบประเมินเรียบร้อยแล้ว" });
  }
  const surveyDelete = p.match(/^\/api\/admin\/surveys\/([^/]+)$/);
  if (surveyDelete && method === "DELETE") {
    const user = await authUser(req, env);
    if (!user || user.role !== "admin") return json({ message: "เฉพาะผู้ดูแลระบบเท่านั้นที่ลบแบบประเมินได้" }, 403);
    await env.DB.prepare("DELETE FROM surveys WHERE id=?").bind(surveyDelete[1]).run();
    return json({ message: "ลบแบบประเมินเรียบร้อยแล้ว" });
  }
  if (p === "/api/member/surveys" && method === "GET") {
    const user = await authUser(req, env);
    if (!user || user.role !== "member") return json({ message: "กรุณาเข้าสู่ระบบสมาชิก" }, 401);
    const member = await env.DB.prepare("SELECT id,approval_status FROM members WHERE user_id=?").bind(user.id).first();
    if (!member || member.approval_status !== "approved") return json({ surveys: [] });
    const q = await env.DB.prepare("SELECT s.*,a.title AS activity_title FROM surveys s LEFT JOIN activities a ON a.id=s.activity_id WHERE s.is_active=1 AND (s.activity_id IS NULL OR EXISTS(SELECT 1 FROM activity_registrations r WHERE r.activity_id=s.activity_id AND r.member_id=?)) ORDER BY s.created_at DESC").bind(member.id).all();
    const surveys=[];
    for (const x of q.results || []) {
      const questions=await env.DB.prepare("SELECT id,question_text,question_type,options_json,required,sort_order FROM survey_questions WHERE survey_id=? ORDER BY sort_order").bind(x.id).all();
      const answered=await env.DB.prepare("SELECT COUNT(*) n FROM survey_responses WHERE survey_id=? AND member_id=?").bind(x.id,member.id).first();
      if (!answered.n) surveys.push({...x,questions:questions.results||[]});
    }
    return json({ surveys });
  }
  const surveyResponse = p.match(/^\/api\/member\/surveys\/([^/]+)\/responses$/);
  if (surveyResponse && method === "POST") {
    const user = await authUser(req, env);
    if (!user || user.role !== "member") return json({ message: "กรุณาเข้าสู่ระบบสมาชิก" }, 401);
    const member = await env.DB.prepare("SELECT id,approval_status FROM members WHERE user_id=?").bind(user.id).first();
    if (!member || member.approval_status !== "approved") return json({ message: "บัญชีสมาชิกยังไม่ได้รับอนุมัติ" }, 403);
    const survey = await env.DB.prepare("SELECT id FROM surveys WHERE id=? AND is_active=1").bind(surveyResponse[1]).first();
    if (!survey) return json({ message: "ไม่พบแบบประเมินที่เปิดใช้งาน" }, 404);
    const b = await body(req), qs = await env.DB.prepare("SELECT id,required FROM survey_questions WHERE survey_id=?").bind(survey.id).all();
    for (const q of qs.results || []) if (q.required && (b.answers?.[q.id] === undefined || b.answers[q.id] === "")) return json({ message: "กรุณาตอบคำถามที่จำเป็นให้ครบถ้วน" }, 400);
    await env.DB.prepare("INSERT INTO survey_responses(id,survey_id,member_id,answers_json,submitted_at) VALUES(?,?,?,?,?)").bind(uid(),survey.id,member.id,JSON.stringify(b.answers||{}),Date.now()).run();
    return json({ message: "ส่งแบบประเมินเรียบร้อยแล้ว" }, 201);
  }

  // Certificates: upload per activity and optional member assignment.
  if (p === "/api/admin/certificates" && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const q = await env.DB.prepare("SELECT c.*,a.title AS activity_title,m.genh_id,u.full_name FROM certificates c LEFT JOIN activities a ON a.id=c.activity_id LEFT JOIN members m ON m.id=c.member_id LEFT JOIN users u ON u.id=m.user_id ORDER BY c.created_at DESC LIMIT 500").all();
    return json({ certificates: q.results || [] });
  }
  if (p === "/api/admin/certificates" && method === "POST") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์จัดการเกียรติบัตร" }, 403);
    const form = await req.formData(), file = form.get("file");
    if (!file || typeof file === "string") return json({ message: "กรุณาเลือกไฟล์เกียรติบัตร" }, 400);
    if (file.size > 20*1024*1024) return json({ message: "ไฟล์ต้องมีขนาดไม่เกิน 20 MB" }, 400);
    const x = uid(), key = "certificates/" + x + "/" + safeName(file.name);
    await env.FILES.put(key, file.stream(), { httpMetadata: { contentType: mime(file.type) } });
    await env.DB.prepare("INSERT INTO certificates(id,activity_id,member_id,object_key,file_name,issued_at,uploaded_by,created_at) VALUES(?,?,?,?,?,?,?,?)")
      .bind(x,form.get("activity_id")||null,form.get("member_id")||null,key,safeName(file.name),Date.now(),user.id,Date.now()).run();
    return json({ message: "เพิ่มเกียรติบัตรเรียบร้อยแล้ว", id: x }, 201);
  }
  const certificateDownload = p.match(/^\/api\/admin\/certificates\/([^/]+)\/file$/);
  if (certificateDownload && method === "GET") {
    const user = await authUser(req, env);
    if (!user) return json({ message: "กรุณาเข้าสู่ระบบอีกครั้ง" }, 401);
    const row = await env.DB.prepare("SELECT object_key,file_name FROM certificates WHERE id=?").bind(certificateDownload[1]).first();
    if (!row) return json({ message: "ไม่พบเกียรติบัตร" }, 404);
    const obj = await env.FILES.get(row.object_key);
    if (!obj) return json({ message: "ไม่พบไฟล์เกียรติบัตร" }, 404);
    return new Response(obj.body,{headers:{"content-type":"application/octet-stream","content-disposition":"attachment; filename*=UTF-8''"+encodeURIComponent(row.file_name),"cache-control":"private,no-store"}});
  }
  if (p === "/api/member/certificates" && method === "GET") {
    const user = await authUser(req, env);
    if (!user || user.role !== "member") return json({ message: "กรุณาเข้าสู่ระบบสมาชิก" }, 401);
    const member = await env.DB.prepare("SELECT id FROM members WHERE user_id=?").bind(user.id).first();
    if (!member) return json({ certificates: [] });
    const q = await env.DB.prepare("SELECT c.id,c.file_name,c.issued_at,a.title AS activity_title FROM certificates c LEFT JOIN activities a ON a.id=c.activity_id WHERE c.member_id=? OR (c.member_id IS NULL AND c.activity_id IN (SELECT activity_id FROM activity_registrations WHERE member_id=?)) ORDER BY c.created_at DESC").bind(member.id,member.id).all();
    return json({ certificates: (q.results||[]).map(x=>({...x,url:"/api/member/certificates/"+x.id+"/file"})) });
  }
  const certificateItem = p.match(/^\/api\/admin\/certificates\/([^/]+)$/);
  if (certificateItem && method === "DELETE") {
    const user = await authUser(req, env);
    if (!user || user.role !== "admin") return json({ message: "เฉพาะผู้ดูแลระบบเท่านั้นที่ลบเกียรติบัตรได้" }, 403);
    const row = await env.DB.prepare("SELECT object_key FROM certificates WHERE id=?").bind(certificateItem[1]).first();
    if (!row) return json({ message: "ไม่พบเกียรติบัตร" }, 404);
    await env.FILES.delete(row.object_key);
    await env.DB.prepare("DELETE FROM certificates WHERE id=?").bind(certificateItem[1]).run();
    return json({ message: "ลบเกียรติบัตรเรียบร้อยแล้ว" });
  }
  const memberCertificate = p.match(/^\/api\/member\/certificates\/([^/]+)\/file$/);
  if (memberCertificate && method === "GET") {
    const user = await authUser(req, env);
    if (!user || user.role !== "member") return json({ message: "กรุณาเข้าสู่ระบบสมาชิก" }, 401);
    const member = await env.DB.prepare("SELECT id FROM members WHERE user_id=?").bind(user.id).first();
    const row = await env.DB.prepare("SELECT c.object_key,c.file_name FROM certificates c WHERE c.id=? AND (c.member_id=? OR (c.member_id IS NULL AND c.activity_id IN (SELECT activity_id FROM activity_registrations WHERE member_id=?)))").bind(member?.id||"",member?.id||"",member?.id||"").first();
    if (!row) return json({ message: "ไม่พบเกียรติบัตร" }, 404);
    const obj = await env.FILES.get(row.object_key);
    return obj ? new Response(obj.body,{headers:{"content-type":"application/octet-stream","content-disposition":"attachment; filename*=UTF-8''"+encodeURIComponent(row.file_name),"cache-control":"private,no-store"}}) : json({message:"ไม่พบไฟล์"},404);
  }

  // Reports
  if (p === "/api/admin/reports/summary" && method === "GET") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee","advisor"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์เข้าถึงรายงาน" }, 403);
    const [members,activities,checkins,hours,points] = await Promise.all([
      env.DB.prepare("SELECT COUNT(*) n FROM members").first(),
      env.DB.prepare("SELECT COUNT(*) n FROM activities").first(),
      env.DB.prepare("SELECT COUNT(*) n FROM checkins").first(),
      env.DB.prepare("SELECT COALESCE(SUM(hours),0) n FROM hour_requests WHERE status='approved'").first(),
      env.DB.prepare("SELECT COALESCE(SUM(points),0) n FROM point_ledger").first()
    ]);
    return json({members:members.n,activities:activities.n,checkins:checkins.n,approvedHours:hours.n,points:points.n});
  }
  if (p === "/api/admin/reports/export.csv" && method === "GET") {
    const user = await authUser(req, env);
    if (!user || !["admin","committee","advisor"].includes(user.role)) return json({ message: "ท่านไม่มีสิทธิ์ส่งออกรายงาน" }, 403);
    const q = await env.DB.prepare("SELECT u.full_name,u.email,m.genh_id,m.member_type,m.institution_name,m.student_id,m.year_level,m.programme,m.approval_status,COALESCE((SELECT SUM(hours) FROM hour_requests h WHERE h.member_id=m.id AND h.status='approved'),0) AS approved_hours,COALESCE((SELECT SUM(points) FROM point_ledger l WHERE l.member_id=m.id),0) AS points FROM members m JOIN users u ON u.id=m.user_id ORDER BY u.full_name").all();
    const rows = [["full_name","email","genh_id","member_type","institution","student_id","year_level","programme","approval_status","approved_hours","points"],...(q.results||[]).map(x=>[x.full_name,x.email,x.genh_id,x.member_type,x.institution_name,x.student_id,x.year_level,x.programme,x.approval_status,x.approved_hours,x.points])];
    const csv = "\uFEFF" + rows.map(r=>r.map(v=>'"'+String(v??"").replace(/"/g,'""')+'"').join(",")).join("\r\n");
    return new Response(csv,{headers:{"content-type":"text/csv; charset=utf-8","content-disposition":"attachment; filename=genh-report.csv","cache-control":"no-store"}});
  }

  return null;
}
