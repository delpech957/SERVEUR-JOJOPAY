// JoJoPay - serveur de référence : registre des comptes, vérification de chaque opération,
// PIN haché (argon2id), appareil de confiance, PIN/biométrie par montant et après inactivité, plafonds.
import express from "express";
import argon2 from "argon2";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";

class E extends Error { constructor(s, c, x) { super(c); this.s = s; this.c = c; this.x = x; } }
const H = (t) => crypto.createHash("sha256").update(t).digest("hex");
const num = (v, d) => (v === undefined ? d : Number(v));

export async function createApp(o = {}) {
  const C = {
    stepUpAmount: num(o.stepUpAmount, 50000),           // au-dessus : PIN ou biométrie à chaque opération
    inactMs: num(o.inactMs, 5 * 60 * 1000),             // inactivité : PIN ou biométrie à nouveau
    idleMs: num(o.idleMs, 15 * 60 * 1000),              // session expirée
    stepUpMs: num(o.stepUpMs, 60 * 1000),               // validité d'une vérification (1 seule opération)
    limits: { particulier: { tx: 500000, day: 2000000 }, vendeur: { tx: 2000000, day: 10000000 }, marchand: { tx: 5000000, day: 20000000 } },
    maxFails: { particulier: 3, vendeur: 3, marchand: 2 },
    secret: o.secret || crypto.randomBytes(32).toString("hex"),
  };
  const db = new DatabaseSync(o.db || ":memory:");
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
  CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, phone TEXT NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL, dob TEXT, surface TEXT,
    pin_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', block_reason TEXT, fails INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, UNIQUE(phone,type));
  CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, device_id TEXT NOT NULL, public_key TEXT NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL, UNIQUE(account_id,device_id));
  CREATE TABLE IF NOT EXISTS tx(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, ts INTEGER NOT NULL, amount INTEGER NOT NULL, fee INTEGER NOT NULL, actor INTEGER NOT NULL, counterpart TEXT, idem TEXT, UNIQUE(actor,idem));
  CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, tx_id INTEGER NOT NULL, account_id INTEGER NOT NULL, delta INTEGER NOT NULL, ts INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, account_id INTEGER NOT NULL, device_id INTEGER NOT NULL, created INTEGER NOT NULL, last_active INTEGER NOT NULL, locked INTEGER NOT NULL DEFAULT 0, stepup_until INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS challenges(session_id INTEGER PRIMARY KEY, nonce TEXT NOT NULL, exp INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT, detail TEXT);`);
  const q = (s, ...a) => db.prepare(s).get(...a), all = (s, ...a) => db.prepare(s).all(...a), run = (s, ...a) => db.prepare(s).run(...a);
  const now = () => Date.now();
  const audit = (actor, action, target, detail) => run("INSERT INTO audit(ts,actor,action,target,detail) VALUES(?,?,?,?,?)", now(), actor, action, String(target ?? ""), detail ? JSON.stringify(detail) : null);
  for (const n of ["MM", "FEES", "CASH"]) run("INSERT OR IGNORE INTO accounts(phone,type,name,pin_hash,created) VALUES(?,?,?,?,?)", "sys:" + n, "system", n, "-", now());
  const SYS = Object.fromEntries(["MM", "FEES", "CASH"].map((n) => [n, q("SELECT id FROM accounts WHERE phone=?", "sys:" + n).id]));
  const bal = (id) => q("SELECT COALESCE(SUM(delta),0) b FROM ledger WHERE account_id=?", id).b;

  // ---- registre : une écriture = une opération équilibrée (somme = 0), jamais de solde négatif
  function post(kind, actor, amount, fee, cp, entries, idem) {
    if (entries.reduce((t, e) => t + e[1], 0) !== 0) throw new E(500, "ledger_unbalanced");
    const need = {};
    for (const [a, d] of entries) need[a] = (need[a] || 0) + d;
    for (const a in need) if (need[a] < 0 && q("SELECT type FROM accounts WHERE id=?", a).type !== "system" && bal(a) + need[a] < 0) throw new E(422, "insufficient_funds");
    run("BEGIN IMMEDIATE");
    try {
      const r = run("INSERT INTO tx(kind,ts,amount,fee,actor,counterpart,idem) VALUES(?,?,?,?,?,?,?)", kind, now(), amount, fee, actor, cp ?? null, idem ?? null);
      for (const [a, d] of entries) run("INSERT INTO ledger(tx_id,account_id,delta,ts) VALUES(?,?,?,?)", r.lastInsertRowid, a, d, now());
      run("COMMIT");
      return Number(r.lastInsertRowid);
    } catch (e) { run("ROLLBACK"); throw e; }
  }

  // ---- PIN : argon2id, compteur d'essais côté serveur
  async function checkPin(acc, pin) {
    if (acc.status !== "active") throw new E(423, "account_blocked");
    if (await argon2.verify(acc.pin_hash, String(pin))) { run("UPDATE accounts SET fails=0 WHERE id=?", acc.id); return; }
    const fresh = q("SELECT fails,status FROM accounts WHERE id=?", acc.id), f = fresh.fails + 1, lim = C.maxFails[acc.type];
    if (f >= lim) {
      run("UPDATE accounts SET fails=0,status='blocked',block_reason=? WHERE id=?", lim + " codes PIN incorrects", acc.id);
      run("DELETE FROM sessions WHERE account_id=?", acc.id);
      audit("system", "auto_block", acc.id, { reason: "pin" });
      throw new E(423, "account_blocked");
    }
    run("UPDATE accounts SET fails=? WHERE id=?", f, acc.id);
    throw new E(401, "bad_pin", { remaining: lim - f });
  }

  const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
  const hits = new Map();
  const limiter = (req, res, next) => { const k = req.ip + req.path, n = now(), a = (hits.get(k) || []).filter((t) => n - t < 60000); a.push(n); hits.set(k, a); a.length > 30 ? next(new E(429, "too_many_requests")) : next(); };
  const app = express();
  app.use(express.json({ limit: "20kb" }));

  // ---- inscription et connexion
  const weak = (p) => /^(\d)\1+$/.test(p) || "0123456789".includes(p) || "9876543210".includes(p);
  app.post("/auth/register", limiter, wrap(async (req, res) => {
    const { phone, type = "particulier", name, dob, pin, deviceId, publicKey, surface = "p" } = req.body;
    if (!/^\d{8,15}$/.test(phone || "") || !["particulier", "vendeur"].includes(type) || !name || !deviceId || !publicKey) throw new E(400, "bad_request");
    if (!/^\d{4,6}$/.test(String(pin)) || weak(String(pin))) throw new E(400, "weak_pin");
    if (q("SELECT 1 x FROM accounts WHERE phone=? AND type=?", phone, type) || q("SELECT 1 x FROM accounts WHERE phone=? AND type='marchand'", phone)) throw new E(409, "phone_in_use"); // un numéro de marchand agréé ne partage jamais son numéro
    const hash = await argon2.hash(String(pin), { type: argon2.argon2id });
    const r = run("INSERT INTO accounts(phone,type,name,dob,surface,pin_hash,created) VALUES(?,?,?,?,?,?,?)", phone, type, name, dob ?? null, type == "vendeur" ? surface : null, hash, now());
    run("INSERT INTO devices(account_id,device_id,public_key,status,created) VALUES(?,?,?,?,?)", r.lastInsertRowid, deviceId, publicKey, "trusted", now());
    audit("system", "register", r.lastInsertRowid, { type });
    res.status(201).json({ id: Number(r.lastInsertRowid) });
  }));
  app.post("/auth/login", limiter, wrap(async (req, res) => {
    const { phone, type = "particulier", pin, deviceId, publicKey } = req.body;
    const acc = q("SELECT * FROM accounts WHERE phone=? AND type=?", String(phone), String(type));
    if (!acc) { await argon2.hash("x"); throw new E(401, "bad_credentials"); }
    await checkPin(acc, pin);
    let dev = q("SELECT * FROM devices WHERE account_id=? AND device_id=?", acc.id, String(deviceId));
    if (!dev && acc.type == "marchand" && !q("SELECT 1 x FROM devices WHERE account_id=?", acc.id) && publicKey) { // 1er appareil d'un marchand créé par un administrateur
      run("INSERT INTO devices(account_id,device_id,public_key,status,created) VALUES(?,?,?,?,?)", acc.id, deviceId, publicKey, "trusted", now());
      dev = q("SELECT * FROM devices WHERE account_id=? AND device_id=?", acc.id, deviceId);
    }
    if (!dev || dev.status !== "trusted") { audit("system", "unknown_device", acc.id); throw new E(403, "device_not_trusted"); }
    const token = crypto.randomBytes(32).toString("base64url");
    run("INSERT INTO sessions(token_hash,account_id,device_id,created,last_active) VALUES(?,?,?,?,?)", H(token), acc.id, dev.id, now(), now());
    res.json({ token });
  }));
  const auth = wrap(async (req, res, next) => {
    const t = (req.headers.authorization || "").replace("Bearer ", ""), s = t && q("SELECT * FROM sessions WHERE token_hash=?", H(t));
    if (!s) throw new E(401, "no_session");
    const acc = q("SELECT * FROM accounts WHERE id=?", s.account_id);
    if (acc.status !== "active") { run("DELETE FROM sessions WHERE account_id=?", acc.id); throw new E(423, "account_blocked"); }
    const dev = q("SELECT * FROM devices WHERE id=?", s.device_id);
    if (!dev || dev.status !== "trusted") throw new E(403, "device_not_trusted");
    const n = now();
    if (n - s.last_active > C.idleMs) { run("DELETE FROM sessions WHERE id=?", s.id); throw new E(401, "session_expired"); }
    const locked = s.locked || n - s.last_active > C.inactMs ? 1 : 0;
    run("UPDATE sessions SET last_active=?,locked=? WHERE id=?", n, locked, s.id);
    req.s = { ...s, locked }; req.acc = acc; req.dev = dev; next();
  });
  // ---- vérification PIN ou biométrie (signature d'un défi par la clé de l'appareil, déverrouillée par l'empreinte ou le visage)
  app.post("/auth/challenge", auth, (req, res) => { const nonce = crypto.randomBytes(24).toString("base64url"); run("INSERT OR REPLACE INTO challenges(session_id,nonce,exp) VALUES(?,?,?)", req.s.id, nonce, now() + 60000); res.json({ nonce }); });
  app.post("/auth/stepup", limiter, auth, wrap(async (req, res) => {
    const { pin, nonce, signature } = req.body;
    if (pin !== undefined) await checkPin(req.acc, pin);
    else {
      const ch = q("SELECT * FROM challenges WHERE session_id=?", req.s.id); run("DELETE FROM challenges WHERE session_id=?", req.s.id);
      if (!ch || ch.nonce !== nonce || ch.exp < now()) throw new E(401, "bad_challenge");
      const ok = crypto.verify("sha256", Buffer.from(nonce), { key: req.dev.public_key, dsaEncoding: "ieee-p1363" }, Buffer.from(String(signature), "base64"));
      if (!ok) throw new E(401, "bad_biometric");
    }
    run("UPDATE sessions SET locked=0,stepup_until=? WHERE id=?", now() + C.stepUpMs, req.s.id);
    res.json({ ok: true, validForMs: C.stepUpMs });
  }));

  // ---- règles de sécurité de chaque opération sortante
  function guard(req, amount) {
    if (req.s.locked) throw new E(428, "stepup_required", { reason: "inactivity" });
    if (amount >= C.stepUpAmount) {
      if (q("SELECT stepup_until u FROM sessions WHERE id=?", req.s.id).u < now()) throw new E(428, "stepup_required", { reason: "amount" });
      return () => run("UPDATE sessions SET stepup_until=0 WHERE id=?", req.s.id); // vérification valable pour une seule opération
    }
    return () => {};
  }
  function limits(acc, amount) {
    const L = C.limits[acc.type];
    if (amount > L.tx) throw new E(422, "limit_per_transaction", { max: L.tx });
    const used = q("SELECT COALESCE(SUM(amount),0) u FROM tx WHERE actor=? AND date(ts/1000,'unixepoch')=date('now') AND kind IN ('transfer','mm','withdraw','pay','v2p')", acc.id).u;
    if (used + amount > L.day) throw new E(422, "limit_per_day", { max: L.day, used });
  }
  const op = (kind, outgoing, fn) => [auth, wrap(async (req, res) => {
    const key = req.headers["idempotency-key"]; if (!key) throw new E(400, "idempotency_key_required");
    const prev = q("SELECT id,amount,fee FROM tx WHERE actor=? AND idem=?", req.acc.id, key);
    if (prev) return res.json({ txId: prev.id, amount: prev.amount, fee: prev.fee, replay: true });
    const amount = Number(req.body.amount);
    if (!Number.isInteger(amount) || amount < 1 || amount > 1e9) throw new E(400, "bad_amount");
    let done = () => {};
    if (outgoing) { limits(req.acc, amount); done = guard(req, amount); } // plafonds d'abord, puis PIN ou biométrie
    const out = fn(req, amount, key); done(); res.json(out);
  })];
  const rnd = (x) => Math.round(x);
  const personal = (phone) => q("SELECT * FROM accounts WHERE phone=? AND type='particulier' AND status='active'", String(phone));

  app.post("/tx/deposit", ...op("deposit", false, (req, A, k) => { // mobile money -> portefeuille : 1 %
    if (req.acc.type !== "particulier") throw new E(403, "not_allowed");
    const fee = rnd(A * 0.01); return { txId: post("deposit", req.acc.id, A, fee, null, [[SYS.MM, -A], [req.acc.id, A - fee], [SYS.FEES, fee]], k), fee, credited: A - fee };
  }));
  app.post("/tx/transfer", ...op("transfer", true, (req, A, k) => { // portefeuille -> portefeuille : 0 %
    const to = personal(req.body.toPhone); if (!to || to.id === req.acc.id || req.acc.type !== "particulier") throw new E(404, "recipient_not_found");
    return { txId: post("transfer", req.acc.id, A, 0, to.phone, [[req.acc.id, -A], [to.id, A]], k), fee: 0 };
  }));
  app.post("/tx/mm", ...op("mm", true, (req, A, k) => { // mobile money -> autre mobile money : 1,5 %, sans toucher au portefeuille
    const { fromOp, toOp, toPhone } = req.body; if (!fromOp || !toOp || fromOp === toOp || !/^\d{8,15}$/.test(String(toPhone))) throw new E(400, "bad_request");
    const fee = rnd(A * 0.015); return { txId: post("mm", req.acc.id, A, fee, String(toPhone), [[SYS.MM, -A], [SYS.MM, A - fee], [SYS.FEES, fee]], k), fee, received: A - fee };
  }));
  app.post("/tx/withdraw", ...op("withdraw", true, (req, A, k) => { // retrait chez un agent : 0 %
    if (!req.body.agentId) throw new E(400, "agent_required");
    return { txId: post("withdraw", req.acc.id, A, 0, String(req.body.agentId), [[req.acc.id, -A], [SYS.CASH, A]], k), fee: 0 };
  }));
  app.post("/tx/v2p", ...op("v2p", true, (req, A, k) => { // vendeur -> particulier du même numéro : 0 %
    const to = req.acc.type === "vendeur" && personal(req.acc.phone); if (!to) throw new E(404, "no_personal_account");
    return { txId: post("v2p", req.acc.id, A, 0, to.phone, [[req.acc.id, -A], [to.id, A]], k), fee: 0 };
  }));
  const sign = (phone, id) => crypto.createHmac("sha256", C.secret).update("v:" + phone + id).digest("hex").slice(0, 16);
  app.post("/vendor/qr", auth, (req, res) => { // code QR permanent, signé par le serveur
    if (req.acc.type !== "vendeur") throw new E(403, "not_allowed");
    const id = crypto.randomBytes(4).toString("hex"); res.json({ payload: `PAY|v:${req.acc.phone}|0|0|${sign(req.acc.phone, id)}|${id}` });
  });
  app.post("/tx/pay", ...op("pay", true, (req, A, k) => { // paiement d'un client à un vendeur (commission 0,5 % au-delà du seuil)
    const p = String(req.body.qr || "").split("|"), phone = (p[1] || "").replace("v:", "");
    if (p[0] !== "PAY" || p[4] !== sign(phone, p[5] || "")) throw new E(400, "invalid_qr");
    const v = q("SELECT * FROM accounts WHERE phone=? AND type='vendeur'", phone);
    if (!v || v.status !== "active") throw new E(409, "merchant_unavailable");
    if (req.acc.type !== "particulier" || req.acc.phone === phone) throw new E(403, "not_allowed");
    const th = v.surface === "g" ? 2500000 : 400000, prior = q("SELECT COALESCE(SUM(amount),0) s FROM tx WHERE kind='pay' AND counterpart=?", String(v.id)).s;
    const c = rnd(Math.max(0, prior + A - Math.max(th, prior)) * 0.005);
    return { txId: post("pay", req.acc.id, A, c, String(v.id), [[req.acc.id, -A], [v.id, A - c], [SYS.FEES, c]], k), commissionOnVendor: c };
  }));
  app.get("/me", auth, (req, res) => res.json({ phone: req.acc.phone, type: req.acc.type, name: req.acc.name, balance: bal(req.acc.id), locked: !!req.s.locked }));
  app.get("/me/history", auth, (req, res) => res.json(all("SELECT t.id,t.kind,t.ts,t.amount,t.fee,t.counterpart,l.delta FROM ledger l JOIN tx t ON t.id=l.tx_id WHERE l.account_id=? ORDER BY l.id DESC LIMIT 50", req.acc.id)));

  // ---- administration : connexion séparée, journal de chaque action
  const adm = new Map(); let adminHash = null;
  if (o.adminPass) adminHash = await argon2.hash(o.adminPass, { type: argon2.argon2id });
  app.post("/admin/login", limiter, wrap(async (req, res) => {
    if (!adminHash || req.body.user !== (o.adminUser || "admin") || !(await argon2.verify(adminHash, String(req.body.password)))) throw new E(401, "bad_credentials");
    const t = crypto.randomBytes(32).toString("base64url"); adm.set(H(t), now()); audit(req.body.user, "admin_login"); res.json({ token: t });
  }));
  const adminAuth = (req, res, next) => { const k = H((req.headers.authorization || "").replace("Bearer ", "")), t = adm.get(k); if (!t || now() - t > 15 * 60 * 1000) return next(new E(401, "admin_required")); adm.set(k, now()); next(); };
  app.get("/admin/accounts", adminAuth, (req, res) => res.json(all("SELECT id,phone,type,name,status,block_reason FROM accounts WHERE type!='system'").map((a) => ({ ...a, balance: bal(a.id) }))));
  app.post("/admin/merchant", adminAuth, wrap(async (req, res) => { // création d'un marchand agréé après validation du dossier
    const { phone, name, pin } = req.body; if (q("SELECT 1 x FROM accounts WHERE phone=?", String(phone))) throw new E(409, "phone_in_use");
    const r = run("INSERT INTO accounts(phone,type,name,pin_hash,created) VALUES(?,?,?,?,?)", String(phone), "marchand", String(name), await argon2.hash(String(pin), { type: argon2.argon2id }), now());
    audit("admin", "create_merchant", r.lastInsertRowid); res.status(201).json({ id: Number(r.lastInsertRowid) });
  }));
  app.post("/admin/block", adminAuth, (req, res) => { // vol ou perte du téléphone : tous les comptes du numéro
    const a = q("SELECT * FROM accounts WHERE id=?", req.body.id); if (!a) throw new E(404, "not_found");
    run("UPDATE accounts SET status='blocked',block_reason=? WHERE phone=?", String(req.body.reason || "Vol ou perte signalé"), a.phone);
    run("DELETE FROM sessions WHERE account_id IN (SELECT id FROM accounts WHERE phone=?)", a.phone); audit("admin", "block", a.id); res.json({ ok: true });
  });
  app.post("/admin/unblock", adminAuth, (req, res) => { // réactivation seulement si les informations de l'abonné correspondent
    const a = q("SELECT * FROM accounts WHERE id=?", req.body.id); if (!a) throw new E(404, "not_found");
    const p = q("SELECT * FROM accounts WHERE phone=? AND type IN ('particulier','marchand')", a.phone) || a, lw = (x) => String(x || "").trim().toLowerCase(), bad = [];
    if (lw(req.body.name) !== lw(p.name)) bad.push("name");
    if (p.dob && req.body.dob !== p.dob) bad.push("dob");
    const last = [...new Set(all("SELECT counterpart c FROM tx WHERE actor=? AND counterpart IS NOT NULL AND kind IN ('transfer','mm','v2p') ORDER BY id DESC", p.id).map((r) => r.c))].slice(0, 5), given = req.body.lastNumbers || [];
    if (last.length && (given.length < Math.min(2, last.length) || !given.every((n) => last.includes(String(n))))) bad.push("lastNumbers");
    if (bad.length) { audit("admin", "unblock_refused", a.id, { bad }); throw new E(422, "verification_failed", { bad }); }
    run("UPDATE accounts SET status='active',block_reason=NULL,fails=0 WHERE phone=?", a.phone); audit("admin", "unblock", a.id); res.json({ ok: true });
  });
  app.get("/admin/audit", adminAuth, (req, res) => res.json(all("SELECT * FROM audit ORDER BY id DESC LIMIT 100")));
  app.get("/admin/ledger-check", adminAuth, (req, res) => res.json({ sum: q("SELECT COALESCE(SUM(delta),0) s FROM ledger").s })); // doit toujours valoir 0

  app.use((err, req, res, next) => (err instanceof E ? res.status(err.s).json({ error: err.c, ...err.x }) : (console.error(err), res.status(500).json({ error: "server_error" }))));
  return { app, db, config: C };
}

if (process.argv[1] && process.argv[1].endsWith("server.js")) {
  const { app } = await createApp({ db: process.env.DB || "jojopay.db", adminPass: process.env.ADMIN_PASSWORD, secret: process.env.QR_SECRET });
  app.listen(process.env.PORT || 3000, () => console.log("JoJoPay server on :" + (process.env.PORT || 3000)));
}
