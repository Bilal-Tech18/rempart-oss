import "reflect-metadata";
import { Module } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";
import express from "express";
import type { AddressInfo } from "node:net";
import { afterEach, expect, test } from "vitest";
import { collectText, findAttack } from "../src/guard/payloads.js";
import { routeOf } from "../src/guard/routes.js";
import { createGuard, installNest, normalizeIp, type GuardEvent, type GuardOptions } from "../src/guard/index.js";

const closers: Array<() => unknown> = [];
afterEach(async () => { for (const c of closers.splice(0)) await c(); });

async function setup(options: GuardOptions = {}) {
  const events: GuardEvent[] = [];
  const guard = createGuard({ mode: "enforce", slowMs: 1, onEvent: (e) => events.push(e), ...options });
  const app = express();
  app.set("trust proxy", "loopback");
  app.use(express.json(), guard.middleware);
  app.all("/ok", (_q, r) => { r.json({ ok: true }); });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  closers.push(() => { server.closeAllConnections(); server.close(); });
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const get = (path: string, ip = "192.0.2.1", headers: Record<string, string> = {}) =>
    fetch(base + path, { headers: { "x-forwarded-for": ip, ...headers } });
  return { events, guard, base, get };
}
const keyIn = (text: string): string => /INTERNAL_API_KEY=(\S+)/.exec(text)![1]!;
const SQLI = `/ok?q=${encodeURIComponent("' OR 1=1--")}`;

test("laisse passer le trafic normal sans événement", async () => {
  const { get, events } = await setup();
  expect((await get("/ok?q=O'Reilly and sons")).status).toBe(200);
  expect(events).toEqual([]);
});

test("bloque les injections répétées, isole les autres visiteurs, et se débloque", async () => {
  const { get, guard } = await setup();
  for (let i = 0; i < 5; i++) await get(SQLI);
  expect((await get("/ok")).status).toBe(403);
  expect((await get("/ok", "192.0.2.2")).status).toBe(200);
  expect(guard.blocked().map((b) => b.actor)).toEqual(["ip:192.0.2.1"]);
  guard.unblock("ip:192.0.2.1");
  expect((await get("/ok")).status).toBe(200);
});

test("le mode monitor ne bloque jamais mais signale", async () => {
  const { get, events } = await setup({ mode: "monitor" });
  for (let i = 0; i < 8; i++) expect((await get(SQLI)).status).toBe(200);
  expect(events.at(-1)!.level).toBe("block");
  expect(events.some((e) => e.type === "blocked")).toBe(false);
});

test("un blocage expire", async () => {
  let clock = 1_000_000;
  const { get } = await setup({ now: () => clock, blockMs: 1000 });
  for (let i = 0; i < 5; i++) await get(SQLI);
  expect((await get("/ok")).status).toBe(403);
  clock += 1001;
  expect((await get("/ok")).status).toBe(200);
});

test("une clé piégée bloque son utilisateur et désigne qui l'a reçue", async () => {
  const { get, events } = await setup();
  const env = await get("/.env");
  expect(env.headers.get("cache-control")).toBe("no-store");
  const key = keyIn(await env.text());
  expect((await get("/ok", "192.0.2.9", { authorization: `Bearer ${key}` })).status).toBe(403);
  expect(events.flatMap((e) => e.signals).find((s) => s.kind === "canary-used")!.detail).toContain("192.0.2.1");
});

test("une clé piégée falsifiée est ignorée, et chaque visiteur a la sienne", async () => {
  const { get } = await setup();
  const a = keyIn(await (await get("/.env")).text());
  const b = keyIn(await (await get("/.env", "192.0.2.2")).text());
  expect(a).not.toBe(b);
  const forged = a.slice(0, -1) + (a.endsWith("0") ? "1" : "0");
  expect((await get("/ok", "192.0.2.3", { "x-api-key": forged })).status).toBe(200);
});

test("un site tiers ne peut pas faire bloquer un visiteur avec quelques images piégées", async () => {
  const { get } = await setup();
  for (let i = 0; i < 40; i++) await get("/.env", "192.0.2.5", { "sec-fetch-site": "cross-site" });
  expect((await get("/ok", "192.0.2.5")).status).toBe(200);
});

test("ni une clé piégée ni des erreurs lancées par un site tiers ne bloquent un innocent", async () => {
  const { get, guard, events } = await setup();
  const key = keyIn(await (await get("/.env", "192.0.2.66")).text());
  const tiers = { "sec-fetch-site": "cross-site" };
  // La requête piégée est refusée, son auteur involontaire ne l'est pas.
  for (let i = 0; i < 5; i++) expect((await get(`/ok?k=${key}`, "192.0.2.5", tiers)).status).toBe(403);
  for (let i = 0; i < 130; i++) await get("/absent", "192.0.2.5", tiers);
  expect(events.some((e) => e.signals.some((s) => s.kind === "error-burst"))).toBe(true);
  expect(guard.blocked()).toEqual([]);
  expect((await get("/ok", "192.0.2.5")).status).toBe(200);
});

test("se dire « site tiers » n'efface pas un blocage mérité, et l'attaquant reste ralenti", async () => {
  const { get, guard, events } = await setup();
  const tiers = { "sec-fetch-site": "cross-site" };
  for (let i = 0; i < 20; i++) await get(SQLI, "192.0.2.7", tiers);
  expect(events.at(-1)!.level).toBe("slow");
  for (let i = 0; i < 5; i++) await get(SQLI, "192.0.2.7");
  expect(guard.blocked().map((b) => b.actor)).toEqual(["ip:192.0.2.7"]);
  expect((await get("/ok", "192.0.2.7", tiers)).status).toBe(403);
});

test("le nombre de blocages simultanés est plafonné", async () => {
  const { get, events } = await setup({ maxBlocks: 1 });
  for (const ip of ["192.0.2.1", "192.0.2.2"]) for (let i = 0; i < 5; i++) await get(SQLI, ip);
  expect((await get("/ok", "192.0.2.1")).status).toBe(403);
  expect((await get("/ok", "192.0.2.2")).status).toBe(200);
  expect(events.some((e) => e.type === "block-skipped")).toBe(true);
});

test("une alerte en panne ne casse pas l'application, et la query n'est pas journalisée", async () => {
  const seen: GuardEvent[] = [];
  const { get } = await setup({ onEvent: (e) => { seen.push(e); throw new Error("panne"); } });
  expect((await get(`${SQLI}&email=a@b.fr`)).status).toBe(200);
  expect(JSON.stringify(seen)).not.toContain("a@b.fr");
});

test("regroupe IPv6 par /64 et refuse un secret court", () => {
  expect(normalizeIp("2001:db8::1")).toBe("2001:db8:0:0::/64");
  expect(normalizeIp("2001:db8:0:0:ffff::2")).toBe("2001:db8:0:0::/64");
  expect(normalizeIp("::ffff:192.0.2.1")).toBe("192.0.2.1");
  expect(() => createGuard({ secret: "court" })).toThrow();
});

test("NestJS : leurres hors préfixe global et analyse du corps", async () => {
  class AppModule {}
  Module({})(AppModule);
  const events: GuardEvent[] = [];
  const app = await NestFactory.create<NestExpressApplication>(AppModule, { logger: false });
  app.setGlobalPrefix("api");
  installNest(app, createGuard({ onEvent: (e) => events.push(e) }));
  await app.listen(0, "127.0.0.1");
  closers.push(() => app.close());
  const base = `http://127.0.0.1:${(app.getHttpServer().address() as AddressInfo).port}`;
  expect(await (await fetch(`${base}/.env`)).text()).toContain("INTERNAL_API_KEY=int_live_");
  await fetch(`${base}/api/x`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ q: "' OR 1=1--" }) });
  expect(events.flatMap((e) => e.signals).map((s) => s.kind)).toContain("attack-payload");
});

test("une attaque répartie sur plusieurs IP est refusée, pas les visiteurs de la même route", async () => {
  let now = 0;
  const { get, events, guard } = await setup({ now: () => now });
  const seen: number[] = [];
  for (let i = 1; i <= 12; i++) seen.push((await get(SQLI, `198.51.100.${i}`)).status);
  expect(seen).toEqual([...Array(7).fill(200), ...Array(5).fill(403)]);
  expect(events.filter((e) => e.type === "campaign")).toHaveLength(1);
  expect((await get("/ok?q=bonjour", "198.51.100.50")).status).toBe(200);
  expect(guard.blocked()).toEqual([]);
  now += 11 * 60_000;
  expect((await get(SQLI, "198.51.100.60")).status).toBe(200);
});

test("des requêtes lancées par un site tiers ne déclarent pas d'attaque répartie", async () => {
  const { get, events } = await setup();
  for (let i = 1; i <= 12; i++) await get(SQLI, `198.51.100.${i}`, { "sec-fetch-site": "cross-site" });
  expect(events.some((e) => e.type === "campaign")).toBe(false);
});

test("signale l'énumération d'identifiants, même lente, sans bloquer", async () => {
  let now = 0;
  const { get, events } = await setup({ now: () => now });
  for (let i = 0; i < 40; i++) { now += 10_000; expect((await get(`/ok?clientId=${i}`)).status).toBe(200); }
  const found = events.flatMap((e) => e.signals).filter((s) => s.kind === "id-enumeration");
  expect(found).toHaveLength(1);
  expect(found[0]!.detail).toContain("/ok?clientid");
  for (let i = 0; i < 12; i++) await get(`/factures/${1000 + i}`, "192.0.2.9");
  expect(events.filter((e) => e.actor === "ip:192.0.2.9").flatMap((e) => e.signals).map((s) => s.kind)).toEqual(["id-enumeration"]);
});

test("reconnaît une route malgré ses identifiants", () => {
  expect(routeOf("/Clients/42/docs/3f2504e0-4f89-41d3-9a0c-0305e82c3301?page=2&userId=7")).toEqual({ route: "/clients/:id/docs/:id?userid", id: "42,3f2504e0-4f89-41d3-9a0c-0305e82c3301,7" });
  expect(routeOf("/produits/chaise-bleue")).toEqual({ route: "/produits/chaise-bleue", id: "" });
});

test("un « % » invalide dans l'URL ne masque pas la charge", async () => {
  const { get } = await setup();
  const codes: number[] = [];
  for (let i = 0; i < 4; i++) codes.push((await get(`/ok?x=%&y=%zz&z=%ff&q=${encodeURIComponent("' OR 1=1--")}`)).status);
  expect(codes).toContain(403);
  expect(findAttack(["/ok?x=100%&q=caf%C3%A9 50% de remise"])).toBeUndefined();
  expect(findAttack(["/ok?x=%&q=%2527%2520OR%25201%253D1--"])).toBe("sqli");
});

test("une charge au milieu ou à la fin d'un long texte est vue", () => {
  const pad = "a".repeat(5_000), long = "a".repeat(80_000);
  expect(findAttack(collectText({ t: `${pad}' OR 1=1--${pad}` }))).toBe("sqli");
  expect(findAttack(collectText({ t: `${long}' OR 1=1--` }))).toBe("sqli");
  for (const c of ["a", "'", " ", "<script ", "%27", "{{", "<a on", "<a ", "'onab", "or 1 ", "1", "/*", "/*!", ";", "javascript:", "data:text/html", "<!entity a ", "; cat a", "constructor", "select sleep "]) {
    const started = performance.now();
    findAttack(collectText({ t: c.repeat(65_536 / c.length) }));
    expect(performance.now() - started).toBeLessThan(500);
  }
});

test("injections courantes : reconnues dans l'URL et dans le corps", () => {
  const attacks: Record<string, string[]> = {
    sqli: ["1 OR 1=1", "1) AND 5489=5489 AND (3412=3412", "admin'--", "admin' #", "1/**/UNION/**/SELECT/**/1,2,3", "1 /*!50000UNION*/ SELECT 1,2", "1; DROP TABLE users", "1 AND SLEEP(5)", "1' AND EXTRACTVALUE(1,CONCAT(0x7e,version()))-- -", "1' ORDER BY 10-- -", "'||(SELECT pg_sleep(5))||'", "1' oR/**/1=1-- -"],
    xss: ["<img src=x onerror=alert`1`>", "<input onfocus=alert(1) autofocus>", "<details open ontoggle=alert(1)>", "\" onmouseover=alert(1) x=\"", "javascript:alert(document.cookie)", "java\tscript:alert(1)", "<iframe srcdoc=\"&lt;script&gt;\">", "<script>alert`1`</script>"],
    traversal: ["..%252f..%252fetc/hosts"], ssti: ["#{7*7}"], command: ["; id", "&& ls -la", "$(whoami)", "| cat config.json"],
    xxe: [`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///x">]>`],
  };
  for (const [kind, list] of Object.entries(attacks)) for (const a of list) {
    expect([a, findAttack([`/s?q=${encodeURIComponent(a)}&page=2`])]).toEqual([a, kind]);
    expect([a, findAttack(collectText({ a: [{ b: a }] }))]).toEqual([a, kind]);
  }
  expect(findAttack(["/login?email=a@b.fr&password[$ne]=x"])).toBe("nosql");
  expect(findAttack(["/login?password%5B%24gt%5D="])).toBe("nosql");
  expect(findAttack(collectText({ password: { $in: ["a"] } }))).toBe("nosql");
  expect(findAttack(collectText(JSON.parse(`{"__proto__":{"admin":true}}`)))).toBe("prototype");
  expect(findAttack(collectText({ "x' OR 1=1--": "1" }))).toBe("sqli");
});

test("des textes ordinaires ne déclenchent rien", () => {
  const texts = ["fiche technique; id client", "Tarif : 10 or 12 = ok", "2 and 2 = 4", "JavaScript: un langage (web)", "javascript:void(0)", "Rock 'n' roll", "L'eau ou l'air", "update le site ; delete le reste", "Voir src/**/x et /* note */", "le chat; cat noir", "order by 2", "Tom & Jerry", "Lancer `id` puis `ls`", "| id | nom |\n|----|-----|", "R&D & id unique", "select a colour from the list", "<p class=\"on\">on part = oui</p>", "<a href=\"https://x.fr/?on=1\">lien</a>", "constructor en JS", "{{prenom}}", "l'option --force", "C'est 'cité' -- fin", "Prix : 5$ [promo]"];
  for (const t of texts) expect([t, findAttack(collectText({ t }))]).toEqual([t, undefined]);
  for (const url of ["/s?a=1&id", "/s?a=1&id=4&cat=2", "/s?filter[status]=ok&sort=-date", "/s?a=x&ls=1", "/p?online=1&on=2"]) expect([url, findAttack([url])]).toEqual([url, undefined]);
});
