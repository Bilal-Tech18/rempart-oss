import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { isSecret } from "../src/audit/passwords.js";
import { idleThrottles, layoutOnlyPages, OWN, ownRules, unvalidatedBodies, unvalidatedWrites } from "../src/audit/rules.js";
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

test("NestJS : signale un corps sans type et un DTO que rien ne vérifie", () => {
  const at = (sources: Record<string, string>) => unvalidatedBodies(new Map(Object.entries(sources))).map((f) => `${f.rule} ${f.file}:${f.line}`);
  const c = (type: string, body = "") => `import { Body, Post } from "@nestjs/common";\nexport class C {\n  @Post()\n  m(@Body() dto: ${type}) { ${body} }\n}`;
  const pipe = { "api/src/main.ts": "app.useGlobalPipes(new ValidationPipe({ whitelist: true }));" };
  expect(at({ "api/src/a.ts": c("CreateDto"), "api/src/b.ts": c("UpdateDto") })).toEqual(["validation-inactive api/src/a.ts:4"]);
  expect(at({ "api/src/a.ts": c("CreateDto"), ...pipe })).toEqual([]);
  expect(at({ "autre/src/a.ts": c("CreateDto"), ...pipe })).toEqual(["validation-inactive autre/src/a.ts:4"]);
  for (const type of ["any", "Record<string, unknown>", "{ nom: string }"]) expect(at({ "api/src/a.ts": c(type), ...pipe })).toEqual(["corps-non-type api/src/a.ts:4"]);
  expect(at({ "api/src/a.ts": c("unknown", "const d = Schema.parse(dto);"), ...pipe })).toEqual([]);
});

test("signale une écriture en base sans schéma, sauf validation ici ou dans une fonction appelée", () => {
  const at = (sources: Record<string, string>) => unvalidatedWrites(new Map(Object.entries(sources))).map((f) => `${f.file}:${f.line}`);
  const action = (check: string) => `"use server";\nexport async function save(form: FormData) {\n  ${check}\n  await prisma.user.update({ where: { id: 1 }, data: { nom: String(form.get("nom")) } });\n}`;
  expect(at({ "a.ts": action("") })).toEqual(["a.ts:2"]);
  expect(at({ "a.ts": action("const d = Profil.safeParse(form);") })).toEqual([]);
  expect(at({ "a.ts": action("lire(form);"), "b.ts": "export function lire(f) {\n  return z.object({}).parse(f);\n}" })).toEqual([]);
  expect(at({ "a.ts": action("JSON.parse(x);") })).toEqual(["a.ts:2"]);
  expect(at({ "r.ts": `router.post("/x", validate(s), async (req, res) => {\n  await db.user.create({ data: { n: req.body.n } });\n});\nrouter.put("/y", async (req, res) => {\n  await db.user.update({ data: { n: req.body.n } });\n});` })).toEqual(["r.ts:4"]);
  expect(at({ "w.ts": `export async function POST(req) {\n  const h = createHmac("sha256", k).update(await req.text());\n}` })).toEqual([]);
  const start = performance.now();
  at({ "a.ts": `req.body db.a.create(\n${"a".repeat(150_000)}`, "b.ts": `req.body db.a.create(\n${"Validat".repeat(20_000)}` });
  expect(performance.now() - start).toBeLessThan(500);
});
