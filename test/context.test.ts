import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, expect, test } from "vitest";
import { review } from "../src/audit/ai.js";
import { ContextIndex, type ContextFile } from "../src/audit/context.js";
import { demoteTests, parseTrivy, safeVersion } from "../src/audit/scanners.js";
import type { Finding } from "../src/audit/types.js";

let root = "";
afterEach(() => rm(root, { recursive: true, force: true }));
async function repo(files: Record<string, string>): Promise<void> {
  root = await mkdtemp(join(tmpdir(), "rempart-ctx-"));
  execFileSync("git", ["init", "-q"], { cwd: root });
  for (const [f, s] of Object.entries(files)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), s); }
}

test("joint le fichier qui pose le hook, et la signature qu'il utilise", () => {
  const ctx = new ContextIndex(new Map([
    ["src/console/index.ts", `import { verify } from './signature.js';\nimport { routes } from './routes.js';\nscope.addHook('preHandler', verify);`],
    ["src/console/routes.ts", `export const routes = (app) => app.get('/x');`],
    ["src/console/signature.ts", `export const verify = 1;`],
    ["src/autre.ts", `import { routes } from './console/routes.js';`],
  ])).for("src/console/routes.ts").map((c) => c.file);
  expect(ctx).toEqual(["src/console/index.ts", "src/console/signature.ts"]);
});

test("résout l'alias @/ et met l'authentification avant le reste", () => {
  const ctx = new ContextIndex(new Map([
    ["apps/web/src/lib/actions/vault.ts", `"use server";\nimport { format } from "@/lib/format";\nimport { requireUser } from "@/lib/authz";`],
    ["apps/web/src/lib/format.ts", "f"], ["apps/web/src/lib/authz.ts", "a"],
  ])).for("apps/web/src/lib/actions/vault.ts").map((c) => c.file);
  expect(ctx).toEqual(["apps/web/src/lib/authz.ts", "apps/web/src/lib/format.ts"]);
});

test("borne la taille du contexte", () => {
  const files = new Map([["a.ts", Array.from({ length: 9 }, (_, i) => `import "./b${i}.js";`).join("\n")]]);
  for (let i = 0; i < 9; i++) files.set(`b${i}.ts`, "x".repeat(30_000));
  expect(new ContextIndex(files).for("a.ts").reduce((n, c) => n + c.source.length, 0)).toBeLessThan(41_000);
});

test("masque aussi les secrets du contexte", async () => {
  await repo({ "app.js": `import { k } from "./auth.js";\napp.post("/x", h);\n`, "auth.js": `export const k = "super-secret-value";\n` });
  const leak: Finding = { id: "R1", source: "gitleaks", rule: "k", title: "t", severity: "high", file: "auth.js", line: 1, verdict: "needs_review", explanation: "", fix: "" };
  const sent = new Map<string, { source: string; context: ContextFile[] }>();
  await review(root, [leak], async (f, source, _a, context) => { sent.set(f, { source, context }); return { results: [] }; }, 5);
  expect(sent.get("app.js")!.context.map((c) => c.file)).toEqual(["auth.js"]);
  expect(sent.has("auth.js")).toBe(true); // relu aussi pour lui-même, masqué de la même façon
  expect(JSON.stringify([...sent.values()])).not.toContain("super-secret-value");
});

test("relit d'abord les écritures et déclare ce qui manque", async () => {
  await repo({ "a.ts": `export async function GET() {}`, "z.ts": `"use server";\nexport async function supprimer() {}` });
  const seen: string[] = [], logs: string[] = [];
  const { coverage } = await review(root, [], async (f) => { seen.push(f); return { results: [] }; }, 1, (m) => logs.push(m));
  expect(seen).toEqual(["z.ts"]);
  expect(coverage.status).toBe("partial");
  expect(logs.join()).toContain("a.ts");
});

test("regroupe les CVE par dépendance et choisit une version qui les corrige toutes", () => {
  const cve = (id: string, s: string, fix: string) => ({ VulnerabilityID: id, PkgName: "hono", InstalledVersion: "4.12.30", Severity: s, FixedVersion: fix, Title: id });
  const out = parseTrivy(JSON.stringify({ Results: [{ Target: "lock", Vulnerabilities: [cve("A", "LOW", "4.13.26"), cve("B", "HIGH", "4.12.34"), cve("C", "MEDIUM", "4.13.5")] }] }));
  expect(out).toHaveLength(1);
  expect(out[0]).toMatchObject({ severity: "high", title: "hono 4.12.30 : 3 vulnérabilités" });
  expect(out[0]!.fix).toContain("4.13.26");
  expect(safeVersion("7.8.5", ["5.7.3, 6.3.2, 7.8.6"])).toBe("7.8.6");
  expect(safeVersion("1.19.14", ["2.1.3", "2.1.6, 1.19.18"])).toBe("2.1.6");
  expect(safeVersion("16.4.3", ["15.5.29, 16.4.5"])).toBe("16.4.5");
  expect(safeVersion("1.0.0", ["1.0.1", ""])).toBeUndefined();
  expect(safeVersion("8.3.4", ["8.3.7, 8.2.5, 8.1.7, 7.3.8, 6.4.6"])).toBe("8.3.7");
  expect(safeVersion("4.12.30", ["4.13.26", "4.12.34"])).toBe("4.13.26");
});

test("un secret dans un test passe en priorité faible, sans disparaître", () => {
  const f = { source: "gitleaks", rule: "k", title: "t", severity: "high", verdict: "needs_review", explanation: "", fix: "" } as const;
  expect(demoteTests({ ...f, file: "src/a.test.ts" })).toMatchObject({ severity: "low", verdict: "needs_review" });
  expect(demoteTests({ ...f, file: "src/latest.ts" }).severity).toBe("high");
});

test("la seconde relecture reçoit les failles connues, ajoute les siennes et ne touche pas aux verdicts", async () => {
  const source = `export function verifyToken(token, role) { return createHmac("sha256", k).update(token); }\napp.post("/simple", h);`;
  await repo({ "src/jeton.ts": source, "src/page.ts": `app.get("/", h);` });
  const calls: Array<{ file: string; known: unknown; alerts: number }> = [];
  const r = (id: string | null, title: string, verdict = "confirmed") => ({ id, title, severity: "low" as const, verdict: verdict as "confirmed", evidence: "createHmac(", explanation: "e", fix: "", edits: [] });
  const alert = { id: "R1", source: "semgrep", rule: "x", title: "t", severity: "low", file: "src/jeton.ts", verdict: "needs_review", explanation: "", fix: "" } as Finding;
  const run = (twice: boolean) => review(root, [alert], async (file, _s, own, _c, known) => {
    calls.push({ file, known, alerts: own.length });
    return { results: file !== "src/jeton.ts" ? [] : known ? [r(null, "Deuxième"), r("R1", "Change le verdict", "false_positive")] : [r("R1", "Alerte"), r(null, "Première")] };
  }, 10, undefined, undefined, twice);
  const { findings, coverage } = await run(true);
  expect(findings.map((f) => [f.id, f.title, f.verdict])).toEqual([["R1", "Alerte", "confirmed"], ["IA1", "Première", "confirmed"], ["IA2", "Deuxième", "confirmed"]]);
  expect(calls.filter((c) => c.known)).toEqual([{ file: "src/jeton.ts", known: [{ title: "Alerte", explanation: "e" }, { title: "Première", explanation: "e" }], alerts: 0 }]);
  expect(coverage.detail).toContain("dont 1 deux fois");
  calls.length = 0;
  await run(false);
  expect(calls.some((c) => c.known)).toBe(false);
});

test("suit les imports Python : absolus, relatifs, sur plusieurs lignes", () => {
  const index = new ContextIndex(new Map([
    ["api/main.py", "from features.notes.routes import router\napp.include_router(router, dependencies=[Depends(verifier)])"],
    ["api/features/notes/routes.py", "import logging\nfrom fastapi import Depends\nfrom features.auth.dependencies import (\n    require_admin,  # garde\n    autre,\n)\nfrom . import schemas\nfrom .service import NoteService as S\nfrom ..partage import outil"],
    ["api/features/auth/dependencies.py", "def require_admin(): ..."], ["api/features/notes/schemas.py", "x"], ["api/features/notes/__init__.py", ""],
    ["api/features/notes/service.py", "import core.db as db"], ["api/features/partage/outil.py", "o"], ["api/core/db.py", "d"], ["logging/x.py", ""],
  ]));
  expect(index.importsOf("api/features/notes/routes.py").sort()).toEqual(["api/features/auth/dependencies.py", "api/features/notes/schemas.py", "api/features/notes/service.py", "api/features/partage/outil.py"]);
  expect(index.importsOf("api/features/notes/service.py")).toEqual(["api/core/db.py"]);
  // Le fichier qui enregistre le routeur et la garde passent devant le reste.
  expect(index.for("api/features/notes/routes.py").map((c) => c.file).slice(0, 2)).toEqual(["api/main.py", "api/features/auth/dependencies.py"]);
});
