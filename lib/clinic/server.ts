// @ts-nocheck
// Сървърна част на приложението за зъболекарския кабинет.
// Всички данни са в Supabase (Postgres). Браузърът никога не говори директно с базата:
// той пита само тези два маршрута, а те проверяват сесията, ролята и въведените данни.
import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);

const COOKIE = "dental_session";
const MAX_AGE = 60 * 60 * 24 * 30; // 30 дни
const ROLES = ["admin", "doctor", "assistant"];
const SHIFTS = ["morning", "afternoon", "none"];
const TO = ["morning", "afternoon", "all"];
const MAX_FAILS = 8;
const LOCK_MS = 5 * 60 * 1000;
const MAX_NEW_CLINICS = 30; // най-много нови кабинети на час (защита от масово създаване)

class ApiError extends Error {
  constructor(code, status = 400) {
    super(code);
    this.code = code;
    this.status = status;
  }
}


/* ---------------- таблици: създават се сами при първа заявка ---------------- */

const SCHEMA_SQL = `
select pg_advisory_xact_lock(827361);

create table if not exists app_clinics (
  id bigint generated always as identity primary key,
  name text not null,
  name_key text not null unique,
  created_at timestamptz not null default now()
);

create table if not exists app_users (
  id bigint generated always as identity primary key,
  clinic_id bigint references app_clinics(id) on delete cascade,
  name text not null,
  username text not null,
  role text not null check (role in ('admin','doctor','assistant')),
  shift text not null default 'none' check (shift in ('morning','afternoon','none')),
  pw_salt text not null,
  pw_hash text not null,
  token_version int not null default 0,
  fails int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists app_materials (
  id bigint generated always as identity primary key,
  clinic_id bigint references app_clinics(id) on delete cascade,
  name text not null,
  name_key text not null,
  qty int not null default 0 check (qty >= 0),
  min_qty int not null default 0,
  use_count int not null default 0,
  expiry text,
  updated_at timestamptz not null default now()
);
alter table app_materials add column if not exists pack int not null default 1;
alter table app_materials add column if not exists price numeric;

create table if not exists app_notes (
  id bigint generated always as identity primary key,
  clinic_id bigint references app_clinics(id) on delete cascade,
  note_text text not null,
  to_who text not null check (to_who in ('morning','afternoon','all')),
  by_id bigint,
  by_name text not null,
  by_shift text not null default 'none',
  at bigint not null,
  done boolean not null default false,
  done_by_name text not null default '',
  done_at bigint not null default 0
);

create table if not exists app_expenses (
  clinic_id bigint not null references app_clinics(id) on delete cascade,
  month text not null,
  tok numeric not null default 0,
  voda numeric not null default 0,
  zaplati numeric not null default 0,
  drugi numeric not null default 0,
  dni int not null default 1,
  updated_at timestamptz not null default now(),
  primary key (clinic_id, month)
);
alter table app_expenses add column if not exists osig numeric not null default 0;
alter table app_expenses add column if not exists danaci numeric not null default 0;

create table if not exists app_settings (
  clinic_id bigint not null references app_clinics(id) on delete cascade,
  key text not null,
  value jsonb not null,
  primary key (clinic_id, key)
);

create table if not exists app_log (
  id bigint generated always as identity primary key,
  clinic_id bigint references app_clinics(id) on delete cascade,
  at timestamptz not null default now(),
  user_id bigint,
  user_name text,
  action text not null,
  detail jsonb not null default '{}'::jsonb
);

create table if not exists app_schedule (
  user_id bigint not null references app_users(id) on delete cascade,
  clinic_id bigint references app_clinics(id) on delete cascade,
  day date not null,
  shift text not null check (shift in ('morning','afternoon','full','off')),
  updated_at timestamptz not null default now(),
  primary key (user_id, day)
);

-- Преход от един кабинет към много: старите таблици получават clinic_id.
alter table app_users add column if not exists clinic_id bigint references app_clinics(id) on delete cascade;
alter table app_materials add column if not exists clinic_id bigint references app_clinics(id) on delete cascade;
alter table app_notes add column if not exists clinic_id bigint references app_clinics(id) on delete cascade;
alter table app_expenses add column if not exists clinic_id bigint references app_clinics(id) on delete cascade;
alter table app_settings add column if not exists clinic_id bigint references app_clinics(id) on delete cascade;
alter table app_log add column if not exists clinic_id bigint references app_clinics(id) on delete cascade;
alter table app_schedule add column if not exists clinic_id bigint references app_clinics(id) on delete cascade;

-- Всички вече въведени данни остават и стават кабинет „Дента Ко“.
do $$
declare cid bigint;
begin
  if exists (select 1 from app_users where clinic_id is null)
     or exists (select 1 from app_materials where clinic_id is null)
     or exists (select 1 from app_notes where clinic_id is null)
     or exists (select 1 from app_expenses where clinic_id is null)
     or exists (select 1 from app_settings where clinic_id is null)
     or exists (select 1 from app_log where clinic_id is null) then
    select id into cid from app_clinics order by id limit 1;
    if cid is null then
      insert into app_clinics (name, name_key) values ('Дента Ко', 'дента ко') returning id into cid;
    end if;
    update app_users set clinic_id = cid where clinic_id is null;
    update app_materials set clinic_id = cid where clinic_id is null;
    update app_notes set clinic_id = cid where clinic_id is null;
    update app_expenses set clinic_id = cid where clinic_id is null;
    update app_settings set clinic_id = cid where clinic_id is null;
    update app_log set clinic_id = cid where clinic_id is null;
  end if;
  update app_schedule s set clinic_id = u.clinic_id from app_users u where s.clinic_id is null and u.id = s.user_id;
  delete from app_schedule where clinic_id is null;
end $$;

-- Ключовете вече са „в рамките на кабинета“: две фирми могат да имат един и същ материал или потребителско име.
do $$
declare r record;
begin
  for r in select conname from pg_constraint where conrelid = 'app_users'::regclass and contype = 'u' and array_length(conkey, 1) = 1 loop
    execute format('alter table app_users drop constraint %I', r.conname);
  end loop;
  for r in select conname from pg_constraint where conrelid = 'app_materials'::regclass and contype = 'u' and array_length(conkey, 1) = 1 loop
    execute format('alter table app_materials drop constraint %I', r.conname);
  end loop;
  for r in select conname from pg_constraint where conrelid = 'app_expenses'::regclass and contype = 'p' and array_length(conkey, 1) = 1 loop
    alter table app_expenses alter column clinic_id set not null;
    execute format('alter table app_expenses drop constraint %I', r.conname);
    alter table app_expenses add primary key (clinic_id, month);
  end loop;
  for r in select conname from pg_constraint where conrelid = 'app_settings'::regclass and contype = 'p' and array_length(conkey, 1) = 1 loop
    alter table app_settings alter column clinic_id set not null;
    execute format('alter table app_settings drop constraint %I', r.conname);
    alter table app_settings add primary key (clinic_id, key);
  end loop;
end $$;

alter table app_users alter column clinic_id set not null;
alter table app_materials alter column clinic_id set not null;
alter table app_notes alter column clinic_id set not null;
alter table app_expenses alter column clinic_id set not null;
alter table app_settings alter column clinic_id set not null;
alter table app_log alter column clinic_id set not null;
alter table app_schedule alter column clinic_id set not null;

create unique index if not exists app_users_clinic_username on app_users (clinic_id, username);
create unique index if not exists app_materials_clinic_key on app_materials (clinic_id, name_key);
create index if not exists app_notes_clinic on app_notes (clinic_id);
create index if not exists app_log_clinic on app_log (clinic_id, id desc);
create index if not exists app_schedule_clinic_day on app_schedule (clinic_id, day);

-- Защита: таблиците са заключени за всички, освен за сървъра на приложението.
-- (Без политики няма достъп през публичния ключ; сървърът ползва служебния ключ.)
alter table app_clinics enable row level security;
alter table app_users enable row level security;
alter table app_materials enable row level security;
alter table app_notes enable row level security;
alter table app_expenses enable row level security;
alter table app_settings enable row level security;
alter table app_log enable row level security;
alter table app_schedule enable row level security;
`;

let migrating = null;
async function migrateOnce() {
  const urls = [process.env.POSTGRES_URL_NON_POOLING, process.env.POSTGRES_URL, process.env.DATABASE_URL].filter(Boolean);
  if (!urls.length) throw new ApiError("no_tables", 503);
  const mod = globalThis.__dentalPg || (await import("pg"));
  const Client = (mod.default && mod.default.Client) || mod.Client;
  let last = null;
  for (const raw of urls) {
    let cs = raw;
    try {
      const u = new URL(raw);
      u.searchParams.delete("sslmode");
      u.searchParams.delete("supa");
      cs = u.toString();
    } catch (e) {}
    const client = new Client({ connectionString: cs, ssl: { rejectUnauthorized: false }, connectionTimeoutMillis: 8000 });
    try {
      await client.connect();
      await client.query(SCHEMA_SQL);
      await client.query("notify pgrst, 'reload schema'");
      await client.end();
      return;
    } catch (e) {
      last = e;
      console.error("migrate failed", e && e.message);
      try { await client.end(); } catch (e2) {}
    }
  }
  throw new ApiError("no_tables", 503);
}
function migrate() {
  if (!migrating) migrating = migrateOnce().finally(() => { migrating = null; });
  return migrating;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ---------------- връзка с базата (Supabase REST) ---------------- */

function cfg() {
  const url = (process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL || "").replace(/\/+$/, "");
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SECRET_KEY || "";
  return { url, key };
}

async function rest(method, path, body, prefer, attempt = 0) {
  const { url, key } = cfg();
  if (!url || !key) throw new ApiError("no_db", 503);
  const headers = { apikey: key, "Content-Type": "application/json" };
  if (key.startsWith("eyJ")) headers.Authorization = "Bearer " + key;
  if (prefer) headers.Prefer = prefer;
  let res;
  try {
    res = await fetch(url + "/rest/v1/" + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
    });
  } catch (e) {
    throw new ApiError("db_unreachable", 503);
  }
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (e) {
    data = null;
  }
  if (!res.ok) {
    const code = data && data.code;
    if (code === "23505") throw new ApiError("conflict", 409);
    if (code === "PGRST002" && attempt < 5) {
      await sleep(900);
      return rest(method, path, body, prefer, attempt + 1);
    }
    if (code === "42P01" || code === "42703" || code === "PGRST205" || code === "PGRST204") {
      if (attempt >= 5) throw new ApiError("no_tables", 503);
      if (attempt === 0) await migrate();
      else await sleep(900);
      return rest(method, path, body, prefer, attempt + 1);
    }
    console.error("db error", method, path.split("?")[0], res.status, code, data && data.message);
    const err = new ApiError("db_error", 502);
    err.info = { status: res.status, code: code || null, msg: String((data && (data.message || data.error)) || text || "").slice(0, 160) };
    throw err;
  }
  return data;
}

const q = (v) => encodeURIComponent(String(v));

const db = {
  select: (table, query) => rest("GET", table + "?" + query),
  insert: async (table, rows) => {
    const r = await rest("POST", table, rows, "return=representation");
    return Array.isArray(r) ? r : [r];
  },
  upsert: async (table, rows, conflict) => {
    const r = await rest("POST", table + "?on_conflict=" + conflict, rows, "resolution=merge-duplicates,return=representation");
    return Array.isArray(r) ? r : [r];
  },
  update: async (table, filter, patch) => {
    const r = await rest("PATCH", table + "?" + filter, patch, "return=representation");
    return Array.isArray(r) ? r : [];
  },
  remove: (table, filter) => rest("DELETE", table + "?" + filter, undefined, "return=minimal"),
};

// Проверява (веднъж за всеки сървърен процес), че базата е с последната схема; ако не е, я обновява сама.
let schemaChecked = false;
async function ensureSchema() {
  if (schemaChecked) return;
  await db.select("app_expenses", "select=osig,danaci&limit=1");
  await db.select("app_materials", "select=pack,price&limit=1");
  await db.select("app_schedule", "select=user_id&limit=1");
  await db.select("app_clinics", "select=id&limit=1");
  await db.select("app_schedule", "select=clinic_id&limit=1");
  schemaChecked = true;
}

/* ---------------- пароли и сесии ---------------- */

async function hashPw(pw, salt) {
  const buf = await scryptAsync(pw, salt, 64);
  return buf.toString("hex");
}

async function checkPw(pw, salt, hash) {
  const a = Buffer.from(await hashPw(pw, salt), "hex");
  const b = Buffer.from(String(hash), "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

function secret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  return createHash("sha256").update("dental-session|" + cfg().key).digest("hex");
}

function mac(body) {
  return createHmac("sha256", secret()).update(body).digest("base64url");
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return body + "." + mac(body);
}

function verifyToken(tok) {
  if (!tok || tok.indexOf(".") < 0) return null;
  const i = tok.indexOf(".");
  const body = tok.slice(0, i);
  const given = tok.slice(i + 1);
  const want = mac(body);
  const a = Buffer.from(given);
  const b = Buffer.from(want);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString());
    if (!p || !Number.isInteger(p.u) || typeof p.e !== "number" || p.e < Date.now()) return null;
    return p;
  } catch (e) {
    return null;
  }
}

function getCookie(req, name) {
  const h = req.headers.get("cookie") || "";
  const parts = h.split(/;\s*/);
  for (const p of parts) {
    const i = p.indexOf("=");
    if (i > 0 && p.slice(0, i) === name) return p.slice(i + 1);
  }
  return "";
}

function isHttps(req) {
  try {
    if (new URL(req.url).protocol === "https:") return true;
  } catch (e) {}
  return req.headers.get("x-forwarded-proto") === "https";
}

function sessionCookie(req, user) {
  const tok = signToken({ u: user.id, v: user.token_version, e: Date.now() + MAX_AGE * 1000 });
  return COOKIE + "=" + tok + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + MAX_AGE + (isHttps(req) ? "; Secure" : "");
}

function clearCookie(req) {
  return COOKIE + "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" + (isHttps(req) ? "; Secure" : "");
}

async function authUser(req) {
  const p = verifyToken(getCookie(req, COOKIE));
  if (!p) return null;
  const r = await db.select("app_users", "select=*&id=eq." + q(p.u) + "&limit=1");
  const u = r[0];
  if (!u || u.token_version !== p.v) return null;
  return u;
}

function checkOrigin(req) {
  const ct = req.headers.get("content-type") || "";
  if (!/application\/json/i.test(ct)) throw new ApiError("forbidden", 403);
  const o = req.headers.get("origin");
  if (!o) return;
  const host = req.headers.get("x-forwarded-host") || req.headers.get("host");
  let oh = "";
  try {
    oh = new URL(o).host;
  } catch (e) {
    throw new ApiError("forbidden", 403);
  }
  if (host && oh !== host) throw new ApiError("forbidden", 403);
}

/* ---------------- проверка на входни данни ---------------- */

function str(v, min, max) {
  const s = String(v == null ? "" : v).trim();
  if (s.length < min || s.length > max) throw new ApiError("bad_input", 400);
  return s;
}
function int(v, min, max) {
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new ApiError("bad_input", 400);
  return n;
}
function num(v, min, max) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max) throw new ApiError("bad_input", 400);
  return n;
}
function uname(v) {
  const s = String(v == null ? "" : v).trim().toLowerCase().replace(/\s+/g, " ");
  if (s.length < 1 || s.length > 40 || /[\u0000-\u001f]/.test(s)) throw new ApiError("bad_input", 400);
  return s;
}
function pass(v) {
  const s = String(v == null ? "" : v);
  if (s.length < 6 || s.length > 200) throw new ApiError("bad_input", 400);
  return s;
}
function oneOf(v, list) {
  if (list.indexOf(v) < 0) throw new ApiError("bad_input", 400);
  return v;
}
function needRole(user, roles) {
  if (roles.indexOf(user.role) < 0) throw new ApiError("forbidden", 403);
}
// Ключ на името на кабинета: без значение главни/малки букви и повече интервали.
function clinicKey(v) {
  return String(v == null ? "" : v).trim().toLowerCase().replace(/\s+/g, " ");
}
// Филтър „само моят кабинет“: добавя се към всяко четене и промяна.
function cw(user) {
  return "clinic_id=eq." + q(user.clinic_id);
}

/* ---------------- превръщане на редове в формата на приложението ---------------- */

const toMaterial = (r) => ({ id: r.id, name: r.name, qty: r.qty, min: r.min_qty, use: r.use_count, pack: r.pack || 1, price: r.price == null ? null : Number(r.price), exp: r.expiry || undefined });
const toNote = (r) => ({
  id: r.id, text: r.note_text, to: r.to_who, by: r.by_id, byName: r.by_name, byShift: r.by_shift,
  at: Number(r.at), done: !!r.done, doneByName: r.done_by_name || "", doneAt: Number(r.done_at) || 0,
});

function finish(st) {
  st.rev = createHash("sha1").update(JSON.stringify(st)).digest("hex").slice(0, 12);
  return st;
}

// Прозорецът на графика: от началото на миналия месец до края на третия следващ месец.
function scheduleRange() {
  const n = new Date();
  const f = (d) => d.toISOString().slice(0, 10);
  return {
    from: f(new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth() - 1, 1))),
    to: f(new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth() + 4, 0))),
  };
}

function dayStr(v) {
  const s = String(v == null ? "" : v);
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) throw new ApiError("bad_input", 400);
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  if (d.getUTCFullYear() !== +m[1] || d.getUTCMonth() !== +m[2] - 1 || d.getUTCDate() !== +m[3] || +m[1] < 2020 || +m[1] > 2100) throw new ApiError("bad_input", 400);
  return s;
}

async function stateFor(user) {
  if (!user) {
    const r = await db.select("app_clinics", "select=id&limit=1");
    return finish({ me: null, setup: r.length === 0 });
  }
  const admin = user.role === "admin";
  const w = cw(user);
  const rng = scheduleRange();
  const [clinics, users, materials, open, done, settings, expenses, log, sched] = await Promise.all([
    db.select("app_clinics", "select=name&id=eq." + q(user.clinic_id) + "&limit=1"),
    db.select("app_users", "select=id,name,username,role,shift&order=id.asc&" + w),
    db.select("app_materials", "select=*&order=id.asc&" + w),
    db.select("app_notes", "select=*&done=eq.false&order=id.asc&" + w),
    db.select("app_notes", "select=*&done=eq.true&order=done_at.desc&limit=30&" + w),
    db.select("app_settings", "select=*&" + w),
    admin ? db.select("app_expenses", "select=*&order=month.asc&" + w) : Promise.resolve([]),
    admin ? db.select("app_log", "select=*&order=id.desc&limit=25&" + w) : Promise.resolve([]),
    db.select("app_schedule", "select=user_id,day,shift&day=gte." + rng.from + "&day=lte." + rng.to + "&order=day.asc&" + w),
  ]);
  const set = {};
  settings.forEach((s) => (set[s.key] = s.value));
  const mats = materials.map(toMaterial);
  const ids = mats.map((m) => m.id);
  const exp = {};
  expenses.forEach((e) => {
    exp[e.month] = { tok: Number(e.tok), voda: Number(e.voda), zaplati: Number(e.zaplati), osig: Number(e.osig || 0), danaci: Number(e.danaci || 0), drugi: Number(e.drugi || 0), dni: e.dni };
  });
  return finish({
    clinic: clinics[0] ? clinics[0].name : "",
    me: { id: user.id, name: user.name, user: user.username, role: user.role, shift: user.shift },
    users: users.map((u) => ({ id: u.id, name: u.name, user: admin ? u.username : "", role: u.role, shift: u.shift })),
    materials: mats,
    notes: open.concat(done).map(toNote),
    expenses: exp,
    order: (Array.isArray(set.order) ? set.order : []).filter((i) => ids.indexOf(i) >= 0),
    demo: set.demo === true,
    log: log.map((l) => ({ at: l.at, who: l.user_name, action: l.action, detail: l.detail || {} })),
    schedule: sched.filter((s) => users.some((u) => u.id === s.user_id)).map((s) => ({ u: s.user_id, d: s.day, s: s.shift })),
    scheduleRange: rng,
  });
}

/* ---------------- помощни действия ---------------- */

async function log(user, action, detail) {
  if (!user) return;
  try {
    await db.insert("app_log", { clinic_id: user.clinic_id, user_id: user.id, user_name: user.name, action, detail: detail || {} });
  } catch (e) {
    console.error("log failed", e && e.code);
  }
}

async function setSetting(cid, key, value) {
  await db.upsert("app_settings", { clinic_id: cid, key, value }, "clinic_id,key");
}

async function getOrder(cid) {
  const r = await db.select("app_settings", "select=*&key=eq.order&clinic_id=eq." + q(cid) + "&limit=1");
  return r[0] && Array.isArray(r[0].value) ? r[0].value.slice() : [];
}

// Безопасна промяна на количество: сравнява старата стойност и опитва пак, ако друг телефон е променил междувременно.
// Винаги в рамките на един кабинет (cid): чужд материал не може да се пипне дори по познат номер.
async function adjustStock(cid, id, dq, du, expiry, byPack, setPack) {
  for (let i = 0; i < 14; i++) {
    if (i > 0) await new Promise((r) => setTimeout(r, Math.random() * 15 * i));
    const rows = await db.select("app_materials", "select=*&id=eq." + q(id) + "&clinic_id=eq." + q(cid) + "&limit=1");
    const m = rows[0];
    if (!m) throw new ApiError("not_found", 404);
    // „Отворих опаковка“ сваля цяла опаковка (ако е известно колко бройки има в нея), а не само една бройка.
    const step = byPack ? Math.max(1, m.pack || 1) : 1;
    let nq = m.qty + dq * step;
    if (byPack && dq < 0 && m.qty >= 1) nq = Math.max(0, nq);
    if (nq < 0) throw new ApiError("nostock", 409);
    const patch = { qty: nq, use_count: Math.max(0, m.use_count + du), updated_at: new Date().toISOString() };
    if (expiry) patch.expiry = expiry;
    if (setPack) patch.pack = setPack;
    const upd = await db.update("app_materials", "id=eq." + q(id) + "&clinic_id=eq." + q(cid) + "&qty=eq." + q(m.qty), patch);
    if (upd.length) return upd[0];
  }
  throw new ApiError("busy", 409);
}

async function createUser(o) {
  const salt = randomBytes(16).toString("hex");
  const hash = await hashPw(o.pw, salt);
  try {
    const r = await db.insert("app_users", { clinic_id: o.clinic_id, name: o.name, username: o.username, role: o.role, shift: o.shift, pw_salt: salt, pw_hash: hash });
    return r[0];
  } catch (e) {
    if (e instanceof ApiError && e.code === "conflict") throw new ApiError("taken", 409);
    throw e;
  }
}

const DEMO = [
  ["Ръкавици М", 2, 4, 9], ["Маски", 40, 20, 7], ["Анестетик", 3, 3, 12],
  ["Композит A2", 8, 3, 5], ["Игли къси", 25, 10, 4], ["Памучни ролки", 60, 30, 3],
];

async function seedDemo(cid) {
  await db.insert("app_materials", DEMO.map((d) => ({ clinic_id: cid, name: d[0], name_key: d[0].toLowerCase(), qty: d[1], min_qty: d[2], use_count: d[3] })));
  await db.upsert("app_expenses", [
    { clinic_id: cid, month: "2026-01", tok: 158, voda: 49, zaplati: 3272, drugi: 215, dni: 21 },
    { clinic_id: cid, month: "2026-02", tok: 174, voda: 46, zaplati: 3272, drugi: 194, dni: 20 },
  ], "clinic_id,month");
  await db.upsert("app_settings", [{ clinic_id: cid, key: "demo", value: true }, { clinic_id: cid, key: "order", value: [] }], "clinic_id,key");
}

/* ---------------- действията ---------------- */

const open = {
  // Нов кабинет (фирма) със свой администратор. Всеки кабинет е отделен: профили, материали, бележки, разходи.
  async registerclinic(c) {
    const clinicName = str(c.body.clinic, 2, 60).replace(/\s+/g, " ");
    if (/[\u0000-\u001f]/.test(clinicName)) throw new ApiError("bad_input", 400);
    const adminName = str(c.body.name, 1, 80);
    const username = uname(c.body.user);
    const pw = pass(c.body.pw);
    const since = new Date(Date.now() - 3600 * 1000).toISOString();
    const recent = await db.select("app_clinics", "select=id&created_at=gte." + since + "&limit=" + (MAX_NEW_CLINICS + 1));
    if (recent.length > MAX_NEW_CLINICS) throw new ApiError("too_many", 429);
    let clinic;
    try {
      clinic = (await db.insert("app_clinics", { name: clinicName, name_key: clinicKey(clinicName) }))[0];
    } catch (e) {
      if (e instanceof ApiError && e.code === "conflict") throw new ApiError("clinic_taken", 409);
      throw e;
    }
    let user;
    try {
      user = await createUser({ clinic_id: clinic.id, name: adminName, username, role: "admin", shift: "none", pw });
      if (c.body.demo === true) await seedDemo(clinic.id);
    } catch (e) {
      try { await db.remove("app_clinics", "id=eq." + q(clinic.id)); } catch (e2) {}
      throw e;
    }
    await log(user, "register", { clinic: clinicName });
    c.user = user;
    c.cookies.push(sessionCookie(c.req, user));
  },

  async login(c) {
    const username = uname(c.body.user);
    const pw = String(c.body.pw == null ? "" : c.body.pw).slice(0, 200);
    const given = c.body.clinic == null ? "" : String(c.body.clinic).trim();
    let clinicId = null;
    if (given) {
      const cl = (await db.select("app_clinics", "select=id&name_key=eq." + q(clinicKey(given)) + "&limit=1"))[0];
      if (!cl) {
        await hashPw(pw, "x");
        throw new ApiError("login", 401);
      }
      clinicId = cl.id;
    }
    const r = await db.select("app_users", "select=*&username=eq." + q(username) + (clinicId ? "&clinic_id=eq." + q(clinicId) : "") + "&limit=2");
    // Същото име има в няколко кабинета: питаме в кой.
    if (!clinicId && r.length > 1) throw new ApiError("need_clinic", 400);
    const u = r[0];
    if (!u) {
      await hashPw(pw, "x"); // да не личи по времето дали има такъв потребител
      throw new ApiError("login", 401);
    }
    if (u.locked_until && new Date(u.locked_until).getTime() > Date.now()) throw new ApiError("locked", 429);
    if (!(await checkPw(pw, u.pw_salt, u.pw_hash))) {
      const fails = (u.fails || 0) + 1;
      const patch = fails >= MAX_FAILS ? { fails: 0, locked_until: new Date(Date.now() + LOCK_MS).toISOString() } : { fails };
      await db.update("app_users", "id=eq." + q(u.id), patch);
      throw new ApiError("login", 401);
    }
    if (u.fails || u.locked_until) await db.update("app_users", "id=eq." + q(u.id), { fails: 0, locked_until: null });
    c.user = u;
    c.cookies.push(sessionCookie(c.req, u));
  },

  async logout(c) {
    c.user = null;
    c.cookies.push(clearCookie(c.req));
  },
};

const secured = {
  async open(c) {
    const m = await adjustStock(c.user.clinic_id, int(c.body.id, 1, 1e15), -1, +1, "", true);
    await log(c.user, "open", { name: m.name });
  },
  async undo(c) {
    const m = await adjustStock(c.user.clinic_id, int(c.body.id, 1, 1e15), +1, -1, "", true);
    await log(c.user, "undo", { name: m.name });
  },
  async toorder(c) {
    const cid = c.user.clinic_id;
    const id = int(c.body.id, 1, 1e15);
    const has = await db.select("app_materials", "select=id&id=eq." + q(id) + "&clinic_id=eq." + q(cid) + "&limit=1");
    if (!has.length) throw new ApiError("not_found", 404);
    const o = await getOrder(cid);
    if (o.indexOf(id) < 0) {
      o.push(id);
      await setSetting(cid, "order", o);
    }
  },
  async clearorder(c) {
    await setSetting(c.user.clinic_id, "order", []);
  },
  async addmat(c) {
    const name = str(c.body.name, 1, 80);
    const byPack = c.body.unit === "pack";
    // Бройките в опаковка са по желание и при единични бройки (по-късно се поправят със setpack).
    const rawPack = c.body.pack;
    if (typeof rawPack === "boolean") throw new ApiError("bad_input", 400);
    const hasPack = rawPack !== undefined && rawPack !== null && String(rawPack).trim() !== "";
    const pack = byPack || hasPack ? int(rawPack, 1, 100000) : 1;
    const n = int(Math.max(0, Math.floor(Number(c.body.qty) || 0)), 0, 1e6);
    const qty = int(byPack ? n * pack : n, 0, 1e6);
    const rawPrice = c.body.price;
    const hasPrice = rawPrice !== undefined && rawPrice !== null && rawPrice !== "";
    const price = hasPrice ? Math.round((num(rawPrice, 0, 1e7) / (byPack ? pack : 1)) * 10000) / 10000 : null;
    const min = int(Math.max(0, Math.floor(Number(c.body.min) || 0)), 0, 1e6);
    let row;
    try {
      row = (await db.insert("app_materials", { clinic_id: c.user.clinic_id, name, name_key: name.toLowerCase(), qty, min_qty: min, pack, price, use_count: 0 }))[0];
    } catch (e) {
      if (e instanceof ApiError && e.code === "conflict") throw new ApiError("dup", 409);
      throw e;
    }
    c.extra.id = row.id;
    await log(c.user, "addmat", { name });
  },
  async setqty(c) {
    const cid = c.user.clinic_id;
    const id = int(c.body.id, 1, 1e15);
    // Празно/липсващо число не бива да става тихо 0.
    if (c.body.qty === null || c.body.qty === undefined || typeof c.body.qty === "boolean" || String(c.body.qty).trim() === "") throw new ApiError("bad_input", 400);
    const qty = int(c.body.qty, 0, 1e6);
    const old = (await db.select("app_materials", "select=id,name,qty&id=eq." + q(id) + "&clinic_id=eq." + q(cid) + "&limit=1"))[0];
    if (!old) throw new ApiError("not_found", 404);
    const rows = await db.update("app_materials", "id=eq." + q(id) + "&clinic_id=eq." + q(cid), { qty, updated_at: new Date().toISOString() });
    if (!rows[0]) throw new ApiError("not_found", 404);
    await log(c.user, "setqty", { name: old.name, from: old.qty, to: qty });
  },
  // Поправка на цената на материал (за всяка роля). Празна цена = без цена.
  async setprice(c) {
    const cid = c.user.clinic_id;
    const id = int(c.body.id, 1, 1e15);
    const raw = c.body.price;
    // Липсващо поле не бива да трие цената тихо; изрично null или празен низ я трие.
    if (raw === undefined || typeof raw === "boolean") throw new ApiError("bad_input", 400);
    const clear = raw === null || String(raw).trim() === "";
    const old = (await db.select("app_materials", "select=id,name,pack,price&id=eq." + q(id) + "&clinic_id=eq." + q(cid) + "&limit=1"))[0];
    if (!old) throw new ApiError("not_found", 404);
    const per = c.body.unit === "pack" && Number(old.pack) > 1 ? Number(old.pack) : 1;
    const price = clear ? null : Math.round((num(raw, 0, 1e7) / per) * 10000) / 10000;
    const rows = await db.update("app_materials", "id=eq." + q(id) + "&clinic_id=eq." + q(cid), { price, updated_at: new Date().toISOString() });
    if (!rows[0]) throw new ApiError("not_found", 404);
    await log(c.user, "setprice", { name: old.name, from: old.price == null ? null : Number(old.price), to: price });
  },
  // Поправка на броя в една опаковка (за всяка роля). Празно или 1 = не е на опаковки. Наличността (в бройки) не се променя.
  async setpack(c) {
    const cid = c.user.clinic_id;
    const id = int(c.body.id, 1, 1e15);
    const raw = c.body.pack;
    if (raw === undefined || typeof raw === "boolean") throw new ApiError("bad_input", 400);
    const clear = raw === null || String(raw).trim() === "";
    const pack = clear ? 1 : int(raw, 1, 100000);
    const old = (await db.select("app_materials", "select=id,name,pack&id=eq." + q(id) + "&clinic_id=eq." + q(cid) + "&limit=1"))[0];
    if (!old) throw new ApiError("not_found", 404);
    const rows = await db.update("app_materials", "id=eq." + q(id) + "&clinic_id=eq." + q(cid), { pack, updated_at: new Date().toISOString() });
    if (!rows[0]) throw new ApiError("not_found", 404);
    await log(c.user, "setpack", { name: old.name, from: old.pack || 1, to: pack });
  },
  async delivery(c) {
    const n = int(c.body.qty, 1, 100000);
    const byPack = c.body.unit === "pack";
    const pack = byPack ? int(c.body.pack, 1, 100000) : 0;
    const qty = int(byPack ? n * pack : n, 1, 1000000);
    const exp = c.body.exp ? str(c.body.exp, 1, 20) : "";
    const m = await adjustStock(c.user.clinic_id, int(c.body.id, 1, 1e15), qty, 0, exp, false, byPack ? pack : 0);
    await log(c.user, "delivery", byPack ? { name: m.name, qty, packs: n, pack } : { name: m.name, qty });
  },
  async exsave(c) {
    needRole(c.user, ["admin"]);
    const month = String(c.body.month || "");
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw new ApiError("bad_input", 400);
    await db.upsert("app_expenses", {
      clinic_id: c.user.clinic_id, month, tok: num(c.body.tok, 0, 1e9), voda: num(c.body.voda, 0, 1e9), zaplati: num(c.body.zaplati, 0, 1e9),
      osig: num(c.body.osig == null ? 0 : c.body.osig, 0, 1e9), danaci: num(c.body.danaci == null ? 0 : c.body.danaci, 0, 1e9),
      drugi: num(c.body.drugi, 0, 1e9), dni: int(c.body.dni, 1, 31), updated_at: new Date().toISOString(),
    }, "clinic_id,month");
    await log(c.user, "exsave", { month });
  },
  async sendnote(c) {
    await db.insert("app_notes", {
      clinic_id: c.user.clinic_id, note_text: str(c.body.text, 1, 1000), to_who: oneOf(c.body.to, TO),
      by_id: c.user.id, by_name: c.user.name, by_shift: c.user.shift, at: Date.now(),
    });
  },
  async notedone(c) {
    const w = cw(c.user);
    const id = int(c.body.id, 1, 1e15);
    const n = (await db.select("app_notes", "select=*&id=eq." + q(id) + "&" + w + "&limit=1"))[0];
    if (!n) throw new ApiError("not_found", 404);
    const done = !n.done;
    await db.update("app_notes", "id=eq." + q(id) + "&" + w, { done, done_by_name: done ? c.user.name : "", done_at: done ? Date.now() : 0 });
  },
  async notedel(c) {
    const w = cw(c.user);
    const id = int(c.body.id, 1, 1e15);
    const n = (await db.select("app_notes", "select=*&id=eq." + q(id) + "&" + w + "&limit=1"))[0];
    if (!n) return;
    if (c.user.role !== "admin" && n.by_id !== c.user.id) throw new ApiError("forbidden", 403);
    await db.remove("app_notes", "id=eq." + q(id) + "&" + w);
  },
  async addprofile(c) {
    needRole(c.user, ["admin"]);
    const name = str(c.body.name, 1, 80);
    await createUser({
      clinic_id: c.user.clinic_id, name, username: uname(c.body.user), role: oneOf(c.body.role, ROLES),
      shift: oneOf(c.body.shift || "none", SHIFTS), pw: pass(c.body.pw),
    });
    await log(c.user, "addprofile", { name });
  },
  async delprofile(c) {
    needRole(c.user, ["admin"]);
    const w = cw(c.user);
    const id = int(c.body.id, 1, 1e15);
    if (id === c.user.id) throw new ApiError("forbidden", 403);
    const t = (await db.select("app_users", "select=id,name,role&id=eq." + q(id) + "&" + w + "&limit=1"))[0];
    if (!t) return;
    if (t.role === "admin") {
      const admins = await db.select("app_users", "select=id&role=eq.admin&" + w);
      if (admins.length < 2) throw new ApiError("last_admin", 409);
    }
    await db.remove("app_users", "id=eq." + q(id) + "&" + w);
    await log(c.user, "delprofile", { name: t.name });
  },
  async setshift(c) {
    needRole(c.user, ["admin"]);
    const id = int(c.body.id, 1, 1e15);
    const rows = await db.update("app_users", "id=eq." + q(id) + "&" + cw(c.user), { shift: oneOf(c.body.shift, SHIFTS) });
    if (rows[0]) await log(c.user, "setshift", { name: rows[0].name });
  },
  async setsched(c) {
    const cid = c.user.clinic_id;
    const target = c.body.user === undefined || c.body.user === null || c.body.user === "" ? c.user.id : int(c.body.user, 1, 1e15);
    if (target !== c.user.id) needRole(c.user, ["admin"]);
    const list = Array.isArray(c.body.days) ? c.body.days : [c.body.day];
    if (list.length < 1 || list.length > 62) throw new ApiError("bad_input", 400);
    const days = Array.from(new Set(list.map(dayStr)));
    const sh = String(c.body.shift || "");
    if (sh === "clear") {
      await db.remove("app_schedule", "user_id=eq." + q(target) + "&clinic_id=eq." + q(cid) + "&day=in.(" + days.join(",") + ")");
      return;
    }
    oneOf(sh, ["morning", "afternoon", "full", "off"]);
    const u = (await db.select("app_users", "select=id,name&id=eq." + q(target) + "&clinic_id=eq." + q(cid) + "&limit=1"))[0];
    if (!u) throw new ApiError("not_found", 404);
    const now = new Date().toISOString();
    await db.upsert("app_schedule", days.map((d) => ({ clinic_id: cid, user_id: target, day: d, shift: sh, updated_at: now })), "user_id,day");
    if (target !== c.user.id) await log(c.user, "setsched", { name: u.name || "", days: days.length, shift: sh });
  },
  async changepw(c) {
    const pw = pass(c.body.pw);
    const salt = randomBytes(16).toString("hex");
    const hash = await hashPw(pw, salt);
    const rows = await db.update("app_users", "id=eq." + q(c.user.id), { pw_salt: salt, pw_hash: hash, token_version: c.user.token_version + 1 });
    if (!rows[0]) throw new ApiError("not_found", 404);
    c.user = rows[0];
    c.cookies.push(sessionCookie(c.req, rows[0]));
  },
  async reset(c) {
    needRole(c.user, ["admin"]);
    const w = cw(c.user);
    await db.remove("app_materials", w);
    await db.remove("app_expenses", w);
    await setSetting(c.user.clinic_id, "order", []);
    await setSetting(c.user.clinic_id, "demo", false);
    await log(c.user, "reset", {});
  },
};

/* ---------------- отговори ---------------- */

function json(obj, status, cookies) {
  const h = new Headers({ "Content-Type": "application/json", "Cache-Control": "no-store" });
  (cookies || []).forEach((c) => h.append("Set-Cookie", c));
  return new Response(JSON.stringify(obj), { status: status || 200, headers: h });
}

function failure(e) {
  if (e instanceof ApiError && e.code === "no_db") {
    const { url, key } = cfg();
    return json({ ok: false, error: "no_db", have: { url: !!url, key: !!key } }, e.status);
  }
  if (e instanceof ApiError) return json({ ok: false, error: e.code, info: e.info }, e.status);
  console.error("unexpected", e);
  return json({ ok: false, error: "server" }, 500);
}

export async function handleState(req) {
  try {
    checkOrigin(req);
    await ensureSchema();
    const user = await authUser(req);
    return json({ ok: true, state: await stateFor(user) });
  } catch (e) {
    return failure(e);
  }
}

export async function handleAct(req) {
  let user = null;
  try {
    checkOrigin(req);
    await ensureSchema();
    let body;
    try {
      body = await req.json();
    } catch (e) {
      throw new ApiError("bad_input", 400);
    }
    if (!body || typeof body !== "object") throw new ApiError("bad_input", 400);
    user = await authUser(req);
    const action = String(body.action || "");
    const c = { req, body, user, cookies: [], extra: {} };
    try {
      if (open[action]) {
        await open[action](c);
      } else if (secured[action]) {
        if (!user) throw new ApiError("auth", 401);
        await secured[action](c);
      } else {
        throw new ApiError("bad_input", 400);
      }
    } catch (e) {
      user = c.user;
      throw e;
    }
    return json({ ok: true, ...c.extra, state: await stateFor(c.user) }, 200, c.cookies);
  } catch (e) {
    const res = failure(e);
    // след неуспешно действие връщаме пресни данни, за да не остане екранът остарял
    if (user && e instanceof ApiError && e.status < 500) {
      try {
        const st = await stateFor(user);
        return json({ ok: false, error: e.code, state: st }, e.status);
      } catch (e2) {}
    }
    return res;
  }
}
