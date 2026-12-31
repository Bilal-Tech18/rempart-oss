import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { isSecret } from "../src/audit/passwords.js";
import { idleThrottles, layoutOnlyPages, OWN, ownRules } from "../src/audit/rules.js";
import { parseSemgrep } from "../src/audit/scanners.js";

const IMPORT = `import { Throttle } from "@nestjs/throttler";\n`;
const route = `@Controller()\nexport class C {\n  @Post("code")\n  @Throttle({ default: { limit: 5, ttl: 1 } })\n  verifier() {}\n}\n`;

test("signale une limite de débit sans garde, sauf garde locale ou globale", () => {
  const at = (sources: Record<string, string>) => idleThrottles(new Map(Object.entries(sources))).map((f) => `${f.file}:${f.line}`);
  expect(at({ "api/src/a.ts": IMPORT + route })).toEqual(["api/src/a.ts:5"]);
  expect(at({ "api/src/a.ts": `${IMPORT}@UseGuards(JwtGuard, ThrottlerGuard)\n${route}` })).toEqual([]);
  expect(at({ "api/src/a.ts": IMPORT + route, "api/src/app.module.ts": "{ provide: APP_GUARD, useClass: ThrottlerGuard }" })).toEqual([]);
  // La garde d'une autre application du dépôt ne protège pas celle-ci.
  expect(at({ "api/src/a.ts": IMPORT + route, "autre/src/app.module.ts": "{ provide: APP_GUARD, useClass: ThrottlerGuard }" })).toEqual(["api/src/a.ts:5"]);
});

test("les règles maison gardent le même nom quel que soit le dossier d'installation", () => {
  expect([...readFileSync(ownRules(), "utf8").matchAll(/^ {2}- id: (\S+)$/gm)].map((m) => m[1])).toEqual([...OWN]);
  const [f] = parseSemgrep(JSON.stringify({ results: [{ check_id: "home.moi.outil.rules.secret-par-defaut", path: "a.ts", start: { line: 1 }, extra: { severity: "ERROR", message: "Ce secret est connu. Suite." } }] }), "/x");
  expect(f).toMatchObject({ rule: "rempart.secret-par-defaut", title: "Ce secret est connu" });
  expect(isSecret(f!)).toBe(true); // ligne masquée avant tout envoi à l'IA
});

test("signale une page Next.js dont seul le layout contrôle l'accès", () => {
  const files = { "web/src/app/admin/layout.tsx": `export default async function L() {\n  await requireAdmin();\n}`, "web/src/lib/clients.ts": `export async function listerClients() {\n  return db.client.findMany();\n}` };
  const page = `import { listerClients } from "@/lib/clients";\nexport default async function P() {\n  const c = await listerClients();\n}`;
  const at = (more: Record<string, string>) => layoutOnlyPages(new Map(Object.entries({ ...files, ...more }))).map((f) => `${f.file}:${f.line}`);
  expect(at({ "web/src/app/admin/clients/page.tsx": page })).toEqual(["web/src/app/admin/clients/page.tsx:2"]);
  expect(at({ "web/src/app/public/page.tsx": page })).toEqual([]); // hors du layout
  expect(at({ "web/src/app/admin/a/page.tsx": page.replace("const c", "await requireAdmin();\n  const c") })).toEqual([]);
  expect(at({ "web/src/app/admin/b/page.tsx": `"use client";\n${page}` })).toEqual([]);
  expect(at({ "web/src/app/admin/c/page.tsx": "export default async function P({ params }) {\n  const { id } = await params;\n}" })).toEqual([]);
  // Un contrôle dans la fonction voisine ne compte pas.
  expect(at({ "web/src/app/admin/f/page.tsx": page, "web/src/lib/clients.ts": `export const listerClients = cache(async () => {\n  return db.client.findMany();\n});\nexport async function supprimer() {\n  await requireAdmin();\n}` })).toHaveLength(1);
  // Le contrôle est dans la fonction qui lit les données : c'est le meilleur endroit.
  expect(at({ "web/src/app/admin/d/page.tsx": page, "web/src/lib/clients.ts": `export async function listerClients() {\n  await requireAdmin();\n  return db.client.findMany();\n}` })).toEqual([]);
  // Un nom qui ressemble à un contrôle ne suffit pas : on lit la fonction.
  const espace = { "web/src/lib/espace.ts": `export async function requireEspace() {\n  const e = await espaceCourant();\n  if (!e) throw new Error("aucun espace");\n  return e;\n}` };
  const avec = (nom: string) => page.replace("const c", `await ${nom}();\n  const c`);
  expect(at({ ...espace, "web/src/app/admin/g/page.tsx": avec("requireEspace") })).toHaveLength(1);
  const droits = { "web/src/lib/droits.ts": `export async function requireAdmin() {\n  const u = await requireUser();\n  if (u.role !== "ADMIN") redirect("/");\n}` };
  expect(at({ ...droits, "web/src/app/admin/h/page.tsx": avec("requireAdmin") })).toEqual([]);
  // Un layout de navigateur ne protège rien, mais ses pages chargent leurs données par une API.
  expect(at({ "web/src/app/admin/layout.tsx": `"use client";\nexport default function L() { requireAdmin(); }`, "web/src/app/admin/e/page.tsx": page })).toEqual([]);
});
