// Қазақстан тарихы · 9 — API (Cloudflare Worker + D1)
const ITEMS = 20; // catalog tiles (see public/index.html)
const MODULES = new Set(["p0","p1","p2","p3","p4","p5","p6","p7","p8","p9","p10","bank"]);
const MAX_ST = 6;
const SESSION_DAYS = 90;
const ALPH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const enc = new TextEncoder();

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
const fail = (msg, status = 400) => json({ error: msg }, status);

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const rnd = n => { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; };
const sha256 = async s => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const uid = () => hex(rnd(12));
const newCode = () => { const b = rnd(8); const s = [...b].map(x => ALPH[x % ALPH.length]).join(""); return s.slice(0, 4) + "-" + s.slice(4); };
const normCode = c => { const s = String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, ""); return s.length === 8 ? s.slice(0, 4) + "-" + s.slice(4) : s; };
const normLogin = l => String(l || "").trim().toLowerCase();
const clip = (s, n) => String(s ?? "").trim().slice(0, n);

async function pbkdf2(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const salt = new Uint8Array(saltHex.match(/../g).map(h => parseInt(h, 16)));
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 }, key, 256);
  return hex(bits);
}
async function hashPass(password) { const salt = hex(rnd(16)); return salt + ":" + (await pbkdf2(password, salt)); }
async function checkPass(password, stored) {
  const [salt, h] = String(stored).split(":");
  if (!salt || !h) return false;
  const got = await pbkdf2(password, salt);
  let d = 0; for (let i = 0; i < h.length; i++) d |= h.charCodeAt(i) ^ (got.charCodeAt(i) || 0);
  return d === 0 && got.length === h.length;
}

async function newSession(env, userId) {
  const token = hex(rnd(32));
  await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires) VALUES(?,?,?)")
    .bind(await sha256(token), userId, Date.now() + SESSION_DAYS * 864e5).run();
  return token;
}
async function currentUser(env, req) {
  const m = /^Bearer ([0-9a-f]{64})$/.exec(req.headers.get("authorization") || "");
  if (!m) return null;
  const th = await sha256(m[1]);
  const row = await env.DB.prepare(
    "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?"
  ).bind(th, Date.now()).first();
  if (!row) return null;
  if (row.role === "teacher" && row.removed) return null;
  row._th = th;
  return row;
}

// Logins: 3–32 symbols, letters/digits/._-
const loginOk = l => /^[a-z0-9а-яәғқңөұүһі._-]{3,32}$/i.test(l);
const passOk = p => typeof p === "string" && p.length >= 6 && p.length <= 100;

async function activeStudents(env, teacherId) {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='student' AND teacher_id=? AND removed=0").bind(teacherId).first();
  return r?.n || 0;
}
const ADMIN_CODES = 50;
// The owner's free codes, topped up to `target` (oldest first).
async function currentCodes(env, kind, ownerId, target) {
  if (target <= 0) return [];
  const list = async () => (await env.DB.prepare("SELECT code FROM codes WHERE owner_id=? AND kind=? AND status='free' ORDER BY created_at, code").bind(ownerId, kind).all()).results.map(r => r.code);
  let codes = await list();
  if (codes.length < target) {
    const now = Date.now();
    const add = Array.from({ length: target - codes.length }, (_, k) =>
      env.DB.prepare("INSERT OR IGNORE INTO codes(code,kind,owner_id,status,created_at) VALUES(?,?,?,'free',?)").bind(newCode(), kind, ownerId, now + k));
    await env.DB.batch(add);
    codes = await list();
  }
  return codes.slice(0, target);
}
// Marks a free code used. Returns its owner or null.
async function takeCode(env, code, kind, userId) {
  const row = await env.DB.prepare("SELECT owner_id FROM codes WHERE code=? AND kind=? AND status='free'").bind(code, kind).first();
  if (!row) return null;
  const r = await env.DB.prepare("UPDATE codes SET status='used', used_by=? WHERE code=? AND status='free'").bind(userId, code).run();
  return r.meta.changes === 1 ? row.owner_id : null;
}

async function attemptsOf(env, ids) {
  const map = {}; ids.forEach(id => (map[id] = []));
  if (!ids.length) return map;
  const q = `SELECT user_id,item,label,s,n,at FROM attempts WHERE user_id IN (${ids.map(() => "?").join(",")}) ORDER BY at`;
  const { results } = await env.DB.prepare(q).bind(...ids).all();
  for (const a of results) map[a.user_id].push({ i: a.item, l: a.label, s: a.s, n: a.n, at: a.at });
  return map;
}
async function studentsOf(env, teacherId) {
  const { results } = await env.DB.prepare("SELECT id,name,extra,created_at FROM users WHERE role='student' AND teacher_id=? AND removed=0 ORDER BY created_at").bind(teacherId).all();
  const at = await attemptsOf(env, results.map(s => s.id));
  return results.map(s => ({ id: s.id, name: s.name, cls: s.extra, createdAt: s.created_at, attempts: at[s.id] }));
}

async function state(env, u) {
  const admin = await env.DB.prepare("SELECT id FROM users WHERE role='admin' LIMIT 1").first();
  const out = { setup: !!admin, me: null };
  if (!u) return out;
  out.me = { id: u.id, role: u.role, name: u.name, extra: u.extra, login: u.login };
  if (u.role === "admin") {
    out.codes = await currentCodes(env, "teacher", u.id, ADMIN_CODES);
    const { results } = await env.DB.prepare("SELECT id,name,extra,created_at FROM users WHERE role='teacher' AND removed=0 ORDER BY created_at").all();
    out.teachers = [];
    for (const t of results) out.teachers.push({ id: t.id, name: t.name, school: t.extra, createdAt: t.created_at, students: await studentsOf(env, t.id) });
  } else if (u.role === "teacher") {
    out.students = await studentsOf(env, u.id);
    out.codes = await currentCodes(env, "student", u.id, MAX_ST - out.students.length);
  } else {
    out.attempts = (await attemptsOf(env, [u.id]))[u.id];
    const t = u.teacher_id ? await env.DB.prepare("SELECT name,removed FROM users WHERE id=? AND role='teacher'").bind(u.teacher_id).first() : null;
    out.teacher = t && !t.removed ? { name: t.name } : null;
    out.removed = !!u.removed || !out.teacher;
  }
  return out;
}

async function body(req) { try { return await req.json(); } catch { return {}; } }

async function api(req, env, path) {
  const u = await currentUser(env, req);
  if (req.method === "GET" && path === "state") return json(await state(env, u));

  if (req.method !== "POST") return fail("Not found", 404);
  const b = await body(req);

  if (path === "setup") {
    const exists = await env.DB.prepare("SELECT id FROM users WHERE role='admin' LIMIT 1").first();
    if (exists) return fail("Әкімші бұрын тіркелген.");
    const key = await env.DB.prepare("SELECT v FROM config WHERE k='setup_hash'").first();
    if (!key || (await sha256(normCode(b.key))) !== key.v) return fail("Әкімші кілті дұрыс емес.");
    const login = normLogin(b.login), name = clip(b.name, 80);
    if (!name || !loginOk(login)) return fail("Логин 3–32 таңбадан тұруы керек (әріп, сан, . _ -).");
    if (!passOk(b.password)) return fail("Құпиясөз кемінде 6 таңба болуы керек.");
    const id = uid();
    await env.DB.prepare("INSERT INTO users(id,role,login,name,extra,pass,created_at) VALUES(?,?,?,?,?,?,?)")
      .bind(id, "admin", login, name, "", await hashPass(b.password), Date.now()).run();
    await env.DB.prepare("DELETE FROM config WHERE k='setup_hash'").run();
    return json({ token: await newSession(env, id) });
  }

  if (path === "login") {
    const row = await env.DB.prepare("SELECT * FROM users WHERE login=?").bind(normLogin(b.login)).first();
    if (!row || !(await checkPass(String(b.password || ""), row.pass))) return fail("Логин немесе құпиясөз қате.", 401);
    if (row.role === "teacher" && row.removed) return fail("Бұл мұғалім тіркелгісі жабылған. Әкімшіге хабарласыңыз.", 403);
    return json({ token: await newSession(env, row.id) });
  }

  if (path === "register") {
    const role = b.role === "teacher" ? "teacher" : "student";
    const login = normLogin(b.login), name = clip(b.name, 80), extra = clip(b.extra, role === "teacher" ? 120 : 20);
    if (!name || !extra) return fail("Барлық өрісті толтырыңыз.");
    if (!loginOk(login)) return fail("Логин 3–32 таңбадан тұруы керек (әріп, сан, . _ -).");
    if (!passOk(b.password)) return fail("Құпиясөз кемінде 6 таңба болуы керек.");
    if (await env.DB.prepare("SELECT 1 FROM users WHERE login=?").bind(login).first()) return fail("Бұл логин бос емес. Басқа логин таңдаңыз.");
    const code = normCode(b.code), id = uid();
    if (role === "student") {
      const pre = await env.DB.prepare("SELECT owner_id FROM codes WHERE code=? AND kind='student' AND status='free'").bind(code).first();
      if (!pre) return fail("Код дұрыс емес немесе бұрын қолданылған.");
      if ((await activeStudents(env, pre.owner_id)) >= MAX_ST) return fail("Бұл мұғалімнің оқушы саны шекке (6) жеткен.");
    }
    const owner = await takeCode(env, code, role, id);
    if (!owner) return fail("Код дұрыс емес немесе бұрын қолданылған.");
    await env.DB.prepare("INSERT INTO users(id,role,login,name,extra,teacher_id,pass,created_at) VALUES(?,?,?,?,?,?,?,?)")
      .bind(id, role, login, name, extra, role === "student" ? owner : null, await hashPass(b.password), Date.now()).run();
    return json({ token: await newSession(env, id) });
  }

  if (!u) return fail("Кіру қажет.", 401);

  if (path === "logout") { await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(u._th).run(); return json({ ok: true }); }

  if (path === "password") {
    if (!(await checkPass(String(b.old || ""), u.pass))) return fail("Қазіргі құпиясөз қате.");
    if (!passOk(b.password)) return fail("Жаңа құпиясөз кемінде 6 таңба болуы керек.");
    await env.DB.prepare("UPDATE users SET pass=? WHERE id=?").bind(await hashPass(b.password), u.id).run();
    return json({ ok: true });
  }

  if (path === "code/skip" && (u.role === "admin" || u.role === "teacher")) {
    const r = await env.DB.prepare("UPDATE codes SET status='void' WHERE owner_id=? AND code=? AND status='free'").bind(u.id, normCode(b.code)).run();
    if (!r.meta.changes) return fail("Код табылмады немесе бұрын қолданылған.", 404);
    return json(await state(env, u));
  }

  if (path === "attempt" && u.role === "student") {
    const i = b.i | 0, s = b.s | 0, n = b.n | 0, f = b.f ? 1 : 0, label = clip(b.label, 120);
    if (i < 0 || i >= ITEMS || n < 1 || n > 500 || s < 0 || s > n) return fail("Деректер қате.");
    if (f) { // a "first result" screen can be shown again; keep one record per 6 hours
      const dup = await env.DB.prepare("SELECT 1 FROM attempts WHERE user_id=? AND item=? AND label=? AND s=? AND n=? AND f=1 AND at>?").bind(u.id, i, label, s, n, Date.now() - 6 * 36e5).first();
      if (dup) return json({ ok: true, dup: true });
    }
    await env.DB.prepare("INSERT INTO attempts(user_id,item,label,s,n,f,at) VALUES(?,?,?,?,?,?,?)").bind(u.id, i, label, s, n, f, Date.now()).run();
    return json({ ok: true });
  }

  if (path === "rejoin" && u.role === "student") {
    const code = normCode(b.code);
    const pre = await env.DB.prepare("SELECT owner_id FROM codes WHERE code=? AND kind='student' AND status='free'").bind(code).first();
    if (!pre) return fail("Код дұрыс емес немесе бұрын қолданылған.");
    if ((await activeStudents(env, pre.owner_id)) >= MAX_ST) return fail("Бұл мұғалімнің оқушы саны шекке (6) жеткен.");
    const owner = await takeCode(env, code, "student", u.id);
    if (!owner) return fail("Код дұрыс емес немесе бұрын қолданылған.");
    await env.DB.prepare("UPDATE users SET teacher_id=?, removed=0, extra=COALESCE(NULLIF(?,''),extra) WHERE id=?").bind(owner, clip(b.extra, 20), u.id).run();
    return json({ ok: true });
  }

  if (path === "student/remove" && u.role === "teacher") {
    const r = await env.DB.prepare("UPDATE users SET removed=1 WHERE id=? AND role='student' AND teacher_id=?").bind(String(b.id || ""), u.id).run();
    return r.meta.changes ? json({ ok: true }) : fail("Оқушы табылмады.", 404);
  }

  if (path === "reset" && (u.role === "admin" || u.role === "teacher")) {
    const id = String(b.id || "");
    const q = u.role === "admin" ? "SELECT id FROM users WHERE id=? AND role='teacher' AND removed=0" : "SELECT id FROM users WHERE id=? AND role='student' AND teacher_id=? AND removed=0";
    const row = await (u.role === "admin" ? env.DB.prepare(q).bind(id) : env.DB.prepare(q).bind(id, u.id)).first();
    if (!row) return fail("Пайдаланушы табылмады.", 404);
    const pw = newCode().toLowerCase();
    await env.DB.batch([
      env.DB.prepare("UPDATE users SET pass=? WHERE id=?").bind(await hashPass(pw), id),
      env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(id),
    ]);
    return json({ password: pw });
  }

  if (path === "teacher/remove" && u.role === "admin") {
    const id = String(b.id || "");
    const r = await env.DB.prepare("UPDATE users SET removed=1 WHERE id=? AND role='teacher'").bind(id).run();
    if (!r.meta.changes) return fail("Мұғалім табылмады.", 404);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(id),
      env.DB.prepare("UPDATE codes SET status='void' WHERE owner_id=? AND status='free'").bind(id),
    ]);
    return json({ ok: true });
  }

  return fail("Рұқсат жоқ.", 403);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/m/")) {
      const name = url.pathname.slice(3).replace(/\.html$/, "");
      const u = await currentUser(env, req).catch(() => null);
      if (!u) return fail("Тапсырмалар тек тіркелген пайдаланушыларға ашық.", 401);
      if (!(MODULES.has(name) || (name === "audit" && (u.role === "admin" || u.role === "teacher")))) return fail("Рұқсат жоқ.", 403);
      const r = await env.ASSETS.fetch(new Request(new URL("/m/" + name + ".html", url), { method: "GET" }));
      if (!r.ok) return fail("Табылмады.", 404);
      return new Response(r.body, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "private, no-store" } });
    }
    if (url.pathname.startsWith("/api/")) {
      try { return await api(req, env, url.pathname.slice(5)); }
      catch (e) { console.error(e); return fail("Сервер қатесі. Кейінірек қайталаңыз.", 500); }
    }
    return env.ASSETS ? env.ASSETS.fetch(req) : new Response("Not found", { status: 404 });
  },
};
