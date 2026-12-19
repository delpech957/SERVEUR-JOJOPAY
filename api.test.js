import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createApp } from "../src/server.js";

async function boot(o = {}) {
  const { app, db } = await createApp({ adminPass: "Adm1n-Secret!", ...o });
  const srv = app.listen(0); const base = "http://127.0.0.1:" + srv.address().port;
  const call = async (method, path, body, token, extra = {}) => {
    const r = await fetch(base + path, { method, headers: { "content-type": "application/json", ...(token ? { authorization: "Bearer " + token } : {}), ...extra }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: await r.json().catch(() => ({})) };
  };
  return { call, db, close: () => { srv.closeAllConnections(); srv.close(); } };
}
const device = () => { const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }); return { id: crypto.randomUUID(), pub: publicKey.export({ type: "spki", format: "pem" }), priv: privateKey }; };
const sig = (d, nonce) => crypto.sign("sha256", Buffer.from(nonce), { key: d.priv, dsaEncoding: "ieee-p1363" }).toString("base64");
let idem = 0; const K = () => ({ "idempotency-key": "k" + ++idem });

async function user(S, phone, name, pin = "4827", type = "particulier", extra = {}) {
  const d = device();
  const r = await S.call("POST", "/auth/register", { phone, type, name, dob: "1995-04-12", pin, deviceId: d.id, publicKey: d.pub, ...extra });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const l = await S.call("POST", "/auth/login", { phone, type, pin, deviceId: d.id });
  assert.equal(l.status, 200); return { d, token: l.body.token, phone, pin, type };
}
const bal = async (S, u) => (await S.call("GET", "/me", null, u.token)).body.balance;

test("1. registre côté serveur : opérations vérifiées, solde jamais négatif, registre équilibré", async () => {
  const S = await boot(); const a = await user(S, "0812345678", "Joseph Mukendi"), b = await user(S, "0833000444", "Marie Kabila");
  const dep = await S.call("POST", "/tx/deposit", { amount: 100000 }, a.token, K());
  assert.equal(dep.body.fee, 1000); assert.equal(await bal(S, a), 99000);           // dépôt 1 %
  assert.equal((await S.call("POST", "/tx/transfer", { amount: 5000, toPhone: "0833000444" }, a.token, K())).status, 200);
  assert.equal(await bal(S, b), 5000);                                                   // 0 %
  const mm = await S.call("POST", "/tx/mm", { amount: 10000, fromOp: "MTN", toOp: "Airtel", toPhone: "0850000000" }, a.token, K());
  assert.equal(mm.body.fee, 150); assert.equal(mm.body.received, 9850); assert.equal(await bal(S, a), 94000); // 1,5 %, sans toucher au portefeuille
  assert.equal((await S.call("POST", "/tx/withdraw", { amount: 1000, agentId: "AG1" }, a.token, K())).body.fee, 0);
  assert.equal((await S.call("POST", "/tx/transfer", { amount: 1e7, toPhone: "0833000444" }, a.token, K())).status, 422);   // plafond ou solde
  assert.equal((await S.call("POST", "/tx/transfer", { amount: -5, toPhone: "0833000444" }, a.token, K())).status, 400);     // montant négatif
  assert.equal((await S.call("POST", "/tx/transfer", { amount: 10, toPhone: "0833000444" }, a.token)).status, 400);           // clé d'idempotence obligatoire
  // double dépense : deux envois simultanés de 60 000 avec 93 000 en solde -> un seul passe
  assert.equal(await bal(S, a), 93000);
  const ops = await Promise.all([40000, 40000, 40000].map((x) => S.call("POST", "/tx/transfer", { amount: x, toPhone: "0833000444" }, a.token, K())));
  const ok = ops.filter((o) => o.status === 200).length; assert.equal(ok, 2);   // 93 000 de solde : 2 envois de 40 000 passent, le 3e est refusé
  assert.ok((await bal(S, a)) >= 0);
  const adm = (await S.call("POST", "/admin/login", { user: "admin", password: "Adm1n-Secret!" })).body.token;
  assert.equal((await S.call("GET", "/admin/ledger-check", null, adm)).body.sum, 0);   // somme du registre = 0
  const replay = await S.call("POST", "/tx/deposit", { amount: 100 }, a.token, { "idempotency-key": "rejeu" }), again = await S.call("POST", "/tx/deposit", { amount: 100 }, a.token, { "idempotency-key": "rejeu" });
  assert.ok(again.body.replay && again.body.txId === replay.body.txId); S.close();
});

test("2. PIN haché argon2id, essais comptés par le serveur, appareil de confiance", async () => {
  const S = await boot(); const a = await user(S, "0812345678", "Joseph Mukendi", "4827");
  const row = S.db.prepare("SELECT pin_hash FROM accounts WHERE phone='0812345678'").get();
  assert.match(row.pin_hash, /^\$argon2id\$/); assert.ok(!row.pin_hash.includes("4827"));
  assert.equal((await S.call("POST", "/auth/register", { phone: "0877000111", name: "X", pin: "1111", deviceId: "d", publicKey: "k" })).status, 400); // PIN faible
  const other = device();
  assert.equal((await S.call("POST", "/auth/login", { phone: "0812345678", pin: "4827", deviceId: other.id })).status, 403);            // appareil inconnu
  for (const left of [2, 1]) { const r = await S.call("POST", "/auth/login", { phone: "0812345678", pin: "0000", deviceId: a.d.id }); assert.equal(r.status, 401); assert.equal(r.body.remaining, left); }
  assert.equal((await S.call("POST", "/auth/login", { phone: "0812345678", pin: "0000", deviceId: a.d.id })).body.error, "account_blocked");   // 3e erreur
  assert.equal((await S.call("POST", "/auth/login", { phone: "0812345678", pin: "4827", deviceId: a.d.id })).status, 423);                    // même avec le bon PIN
  assert.ok([401, 423].includes((await S.call("GET", "/me", null, a.token)).status));                                                                      // session ouverte coupée
  const adm = (await S.call("POST", "/admin/login", { user: "admin", password: "Adm1n-Secret!" })).body.token, id = S.db.prepare("SELECT id FROM accounts WHERE phone='0812345678'").get().id;
  assert.equal((await S.call("POST", "/admin/unblock", { id, name: "Joseph Mukendi", dob: "1990-01-01" }, adm)).status, 422);               // mauvaise vérification
  assert.equal((await S.call("POST", "/admin/unblock", { id, name: "joseph mukendi", dob: "1995-04-12" }, adm)).status, 200);
  assert.equal((await S.call("POST", "/auth/login", { phone: "0812345678", pin: "4827", deviceId: a.d.id })).status, 200);
  assert.equal((await S.call("GET", "/admin/accounts", null, a.token)).status, 401);                                                         // un abonné n'est pas administrateur
  // marchand agréé : 2 essais
  await S.call("POST", "/admin/merchant", { phone: "0899000999", name: "Boutique Agréée", pin: "5931" }, adm);
  const m = device(); await S.call("POST", "/auth/login", { phone: "0899000999", type: "marchand", pin: "0000", deviceId: m.id, publicKey: m.pub });
  assert.equal((await S.call("POST", "/auth/login", { phone: "0899000999", type: "marchand", pin: "0000", deviceId: m.id })).body.error, "account_blocked"); S.close();
});

test("3. PIN ou biométrie au-dessus d'un montant et après inactivité, plafonds par opération et par jour", async () => {
  const S = await boot({ inactMs: 700, stepUpAmount: 50000 }); const a = await user(S, "0812345678", "Joseph Mukendi"), b = await user(S, "0833000444", "Marie Kabila");
  await S.call("POST", "/tx/deposit", { amount: 900000 }, a.token, K());
  const send = (x, t = a.token) => S.call("POST", "/tx/transfer", { amount: x, toPhone: "0833000444" }, t, K());
  assert.equal((await send(10000)).status, 200);                                                                // sous le seuil : sans PIN
  let r = await send(60000); assert.equal(r.status, 428); assert.equal(r.body.reason, "amount");                // au-dessus : vérification demandée
  assert.equal((await S.call("POST", "/auth/stepup", { pin: "0000" }, a.token)).status, 401);
  assert.equal((await S.call("POST", "/auth/stepup", { pin: a.pin }, a.token)).status, 200);
  assert.equal((await send(60000)).status, 200);                                                                // PIN accepté pour une opération
  assert.equal((await send(60000)).status, 428);                                                                // à usage unique
  const ch = (await S.call("POST", "/auth/challenge", null, a.token)).body.nonce;                               // biométrie : signature par la clé de l'appareil
  assert.equal((await S.call("POST", "/auth/stepup", { nonce: ch, signature: sig(device(), ch) }, a.token)).status, 401);   // mauvaise clé
  const ch2 = (await S.call("POST", "/auth/challenge", null, a.token)).body.nonce;
  assert.equal((await S.call("POST", "/auth/stepup", { nonce: ch2, signature: sig(a.d, ch2) }, a.token)).status, 200);
  assert.equal((await send(70000)).status, 200);
  await new Promise((r) => setTimeout(r, 900));                                                                 // inactivité
  r = await send(1000); assert.equal(r.status, 428); assert.equal(r.body.reason, "inactivity");
  await S.call("POST", "/auth/stepup", { pin: a.pin }, a.token); assert.equal((await send(1000)).status, 200);
  // plafond par opération (500 000) et par jour (2 000 000 : ici portefeuille limité, on teste par opération)
  await S.call("POST", "/auth/stepup", { pin: a.pin }, a.token); r = await send(600000); assert.equal(r.status, 422); assert.equal(r.body.error, "limit_per_transaction"); S.close();
});

test("3b. plafond par jour", async () => {
  const S = await boot({ stepUpAmount: 1e9 }); const a = await user(S, "0812345678", "Joseph Mukendi"), b = await user(S, "0833000444", "Marie Kabila");
  S.db.prepare("INSERT INTO ledger(tx_id,account_id,delta,ts) VALUES(0,?,?,?)").run(S.db.prepare("SELECT id FROM accounts WHERE phone='0812345678'").get().id, 5000000, Date.now()); // fonds de test
  const send = (x) => S.call("POST", "/tx/transfer", { amount: x, toPhone: "0833000444" }, a.token, K());
  for (let i = 0; i < 4; i++) assert.equal((await send(500000)).status, 200);                                  // 4 x 500 000 = 2 000 000
  const r = await send(1000); assert.equal(r.status, 422); assert.equal(r.body.error, "limit_per_day"); S.close();
});

test("vendeur : QR signé par le serveur, commission 0,5 % au-delà du seuil, virement 0 % vers le particulier", async () => {
  const S = await boot({ stepUpAmount: 1e9 }); const p = await user(S, "0812345678", "Joseph Mukendi"), v = await user(S, "0812345678", "Boutique", "7391", "vendeur", { surface: "p" }), c = await user(S, "0833000444", "Marie Kabila");
  await S.call("POST", "/tx/deposit", { amount: 1000000 }, c.token, K());
  const qr = (await S.call("POST", "/vendor/qr", {}, v.token)).body.payload;
  assert.equal((await S.call("POST", "/tx/pay", { amount: 100, qr: qr.slice(0, -1) + "0" }, c.token, K())).body.error, "invalid_qr");        // QR falsifié
  assert.equal((await S.call("POST", "/tx/pay", { amount: 300000, qr }, c.token, K())).body.commissionOnVendor, 0);                       // sous le seuil de 400 000
  assert.equal((await S.call("POST", "/tx/pay", { amount: 200000, qr }, c.token, K())).body.commissionOnVendor, 500);                     // 100 000 au-dessus du seuil x 0,5 %
  assert.equal(await bal(S, v), 499500);
  assert.equal((await S.call("POST", "/tx/v2p", { amount: 100000 }, v.token, K())).body.fee, 0); assert.equal(await bal(S, p), 100000); S.close();
});
