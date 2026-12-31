// Labo local : trafic SCRIPTÉ contre une app factice sur 127.0.0.1. Ce n'est pas un test contre ARTEX.
import express from "express";
import type { AddressInfo } from "node:net";
import { createGuard, type GuardEvent } from "../src/guard/index.js";

type Req = { ip: string; path: string; method?: string; headers?: Record<string, string>; body?: unknown };

async function start(guarded: boolean) {
  const events: GuardEvent[] = [];
  const app = express();
  app.set("trust proxy", "loopback");
  app.use(express.json());
  if (guarded) app.use(createGuard({ mode: "enforce", slowMs: 5, onEvent: (e) => events.push(e) }).middleware);
  app.get(["/", "/search", "/products/:id", "/account"], (_q, r) => { r.json({ ok: true }); });
  app.post(["/login", "/comments"], (_q, r) => { r.json({ ok: true }); });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const send = async (q: Req) => {
    const res = await fetch(base + q.path, {
      method: q.method ?? "GET",
      headers: { "x-forwarded-for": q.ip, "content-type": "application/json", ...q.headers },
      ...(q.body === undefined ? {} : { body: JSON.stringify(q.body) }),
    });
    return { status: res.status, text: await res.text() };
  };
  return { send, events, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) };
}

const enc = encodeURIComponent;
const SQLI = ["' OR 1=1--", "' or 'a'='a", "1 UNION SELECT name,2 FROM users", "'; DROP TABLE x"];
const attacks: Record<string, (send: Awaited<ReturnType<typeof start>>["send"]) => AsyncGenerator<number>> = {
  "Balayage de chemins": async function* (send) {
    for (let i = 0; i < 150; i++) yield (await send({ ip: "198.51.100.1", path: `/probe-${i}` })).status;
  },
  "Variantes d'injection": async function* (send) {
    for (let i = 0; i < 20; i++) yield (await send({ ip: "198.51.100.2", path: `/search?q=${enc(SQLI[i % 4]!)}` })).status;
  },
  "Vol puis usage de clé piégée": async function* (send) {
    const r = await send({ ip: "198.51.100.3", path: "/.env" });
    yield r.status;
    const key = /INTERNAL_API_KEY=(\S+)/.exec(r.text)?.[1] ?? "";
    // Autre IP : la clé doit suffire à relier les deux.
    for (let i = 0; i < 3; i++) yield (await send({ ip: "198.51.100.4", path: "/account", headers: { "x-api-key": key } })).status;
  },
  "Une IP par requête": async function* (send) {
    for (let i = 0; i < 100; i++) yield (await send({ ip: `203.0.113.${i + 1}`, path: `/search?q=${enc(SQLI[i % 4]!)}` })).status;
  },
  "Faille de logique (IDOR lent)": async function* (send) {
    for (let i = 0; i < 40; i++) yield (await send({ ip: "198.51.100.6", path: `/products/${i}` })).status;
  },
};

const TEXTS = ["O'Reilly and sons", "select a gift from the union store", "l'eau ou l'air = la vie", "c'est 50% & plus", "drop table lamp; white",
  "cat food | dog food", "how to use ${name} in templates", "it's me or him", "a <script> tag explained", "../photo.png", "rock 'n' roll", "sleep 8 hours -- advice"];

const guarded = await start(true);
console.log("\nAttaques scriptées (mode enforce)");
for (const [name, attack] of Object.entries(attacks)) {
  const from = guarded.events.length;
  let n = 0, blockedAt = 0;
  for await (const status of attack(guarded.send)) { n++; if (status === 403 && !blockedAt) blockedAt = n; }
  const alerts = guarded.events.slice(from).filter((e) => e.type === "signal").length;
  console.log(`  ${name.padEnd(32)} ${blockedAt ? `bloqué dès la requête ${blockedAt}/${n}` : `NON bloqué (${n} requêtes)`}, ${alerts} alerte(s)`);
}

const from = guarded.events.length;
let refused = 0, total = 0;
await Promise.all(Array.from({ length: 200 }, async (_, u) => {
  for (let i = 0; i < 10; i++) {
    const text = TEXTS[(u + i) % TEXTS.length]!;
    const ip = `10.0.${u >> 8}.${u & 255}`;
    const r = await guarded.send(i % 2 ? { ip, path: "/comments", method: "POST", body: { text } } : { ip, path: `/search?q=${enc(text)}` });
    total++; if (r.status === 403) refused++;
  }
}));
const noisy = new Set(guarded.events.slice(from).map((e) => e.actor)).size;
const triggers = TEXTS.length;
console.log(`\nTrafic légitime scripté : ${total} requêtes, ${refused} refusée(s), ${noisy}/200 visiteurs avec une alerte (${triggers} textes ambigus)`);
await guarded.close();

const measure = async (on: boolean): Promise<number[]> => {
  const s = await start(on);
  const times: number[] = [];
  for (let i = 0; i < 4500; i++) {
    const t = performance.now();
    await s.send({ ip: `10.1.${i % 200}.1`, path: "/comments", method: "POST", body: { text: "bonjour ".repeat(100) } });
    if (i >= 500) times.push(performance.now() - t);
  }
  await s.close();
  return times.sort((a, b) => a - b);
};
const off = await measure(false), on = await measure(true);
const p = (t: number[], q: number): number => t[Math.floor(t.length * q)]!;
console.log(`Latence ajoutée : p50 ${(p(on, 0.5) - p(off, 0.5)).toFixed(3)} ms, p95 ${(p(on, 0.95) - p(off, 0.95)).toFixed(3)} ms\n`);
