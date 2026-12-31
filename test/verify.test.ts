import { expect, test } from "vitest";
import type { Ask } from "../src/audit/engines.js";
import { Lookup } from "../src/audit/lookup.js";
import { technicalReport } from "../src/audit/report.js";
import type { Finding } from "../src/audit/types.js";
import { neighbours, verify } from "../src/audit/verify.js";

const sources = new Map([
  ["src/webhook.ts", `export async function onStart(directory, code) {\n  return directory.link(code);\n}`],
  ["src/directory.ts", `export function createDirectory() {\n  return {\n    async link(code) {\n      if (attempts > 5) throw new Error("trop d'essais");\n    },\n  };\n}`],
  ["src/main.ts", `import { onStart } from "./webhook.js";\nimport { createDirectory } from "./directory.js";\nbot.on("start", (c) => onStart(createDirectory(), c));`],
  ["src/limite.ts", `export function createLimiter() {\n  return MAX_ESSAIS;\n}`],
]);
const finding: Finding = { id: "IA1", source: "ia", rule: "revue-ia", title: "Aucune limite dans onStart", severity: "high", file: "src/webhook.ts", line: 2, verdict: "confirmed", explanation: "", fix: "", evidence: "directory.link(code)", edits: [{ old_text: "a", new_text: "b" }] };
const result = (over: object) => ({ requests: [], results: [{ id: "IA1", status: "refuted", severity: "low", attacker: "", reason: "limité", proof_file: "src/directory.ts", proof: "if (attempts > 5) throw", ...over }] });
const answers = (...list: object[]): { ask: Ask; sent: any[] } => {
  const sent: any[] = [];
  return { sent, ask: async (_s, payload, schema) => { sent.push(payload); return schema.parse(list[Math.min(sent.length, list.length) - 1]); } };
};

test("fournit d'office les appelants et les fonctions appelées, puis ce qui est demandé", async () => {
  const { ask, sent } = answers({ requests: ["createLimiter"], results: [] }, result({}));
  const { findings, coverage } = await verify(sources, [finding], ask);
  expect(JSON.stringify(sent[0].excerpts)).toContain("src/main.ts");
  expect(JSON.stringify(sent[0].excerpts)).toContain("trop d'essais");
  expect(JSON.stringify(sent[0])).not.toContain("MAX_ESSAIS");
  expect(JSON.stringify(sent[1].excerpts)).toContain("MAX_ESSAIS");
  expect(findings[0]).toMatchObject({ verdict: "false_positive", exploitability: "refuted", edits: [] });
  expect(coverage).toMatchObject({ status: "ok" });
});

test("une réfutation sans citation réelle est ignorée", async () => {
  for (const over of [{ proof: "contrôle inventé ici" }, { proof_file: "src/absent.ts" }, { proof: "" }]) {
    const { findings } = await verify(sources, [finding], answers({ requests: ["directory.link"], results: [] }, result(over)).ask);
    expect(findings[0]).toMatchObject({ verdict: "needs_review", exploitability: "uncertain" });
  }
});

test("une citation d'un fichier jamais montré à l'IA ne compte pas", async () => {
  const { findings } = await verify(sources, [finding], answers(result({ proof_file: "src/limite.ts", proof: "return MAX_ESSAIS" })).ask);
  expect(findings[0]!.exploitability).toBe("uncertain");
});

test("latente reste à vérifier, exploitable est confirmée", async () => {
  const proof = { proof_file: "src/main.ts", proof: "onStart(createDirectory(), c)" };
  expect((await verify(sources, [finding], answers(result({ ...proof, status: "latent" })).ask)).findings[0]!.verdict).toBe("needs_review");
  expect((await verify(sources, [finding], answers(result({ ...proof, status: "exploitable", severity: "medium" })).ask)).findings[0]).toMatchObject({ verdict: "confirmed", severity: "high" });
  expect((await verify(sources, [finding], answers(result({ ...proof, status: "exploitable", severity: "critical" })).ask)).findings[0]!.severity).toBe("critical");
});

test("un échec ou une réponse incomplète garde la faille telle quelle", async () => {
  for (const ask of [answers({ requests: [], results: [] }).ask, (async () => { throw new Error("quota"); }) as Ask]) {
    const { findings, coverage } = await verify(sources, [finding], ask);
    expect(findings[0]).toEqual(finding);
    expect(coverage.status).toBe("failed");
  }
});

test("s'arrête après deux tours, et laisse les scanners tranquilles", async () => {
  const { ask, sent } = answers({ requests: ["inconnu"], results: [] });
  const trivy: Finding = { ...finding, id: "R1", source: "trivy" };
  const { findings } = await verify(sources, [finding, trivy], ask);
  expect(sent.map((s) => s.rounds_left)).toEqual([1, 0]);
  expect(findings[1]).toEqual(trivy);
});

test("la recherche rend les définitions avant les usages, et se limite en taille", () => {
  expect(new Lookup(sources).find(["onStart"]).map((e) => e.file)).toEqual(["src/webhook.ts", "src/main.ts"]);
  expect(new Lookup(sources).find(["../../etc/passwd", "a", "(.*)"])).toEqual([]);
  const big = new Map(Array.from({ length: 200 }, (_, i) => [`f${i}.ts`, `appel(cible);${"x".repeat(900)}`]));
  expect(new Lookup(big).find(["cible"]).reduce((n, e) => n + e.source.length, 0)).toBeLessThan(9_100);
});

test("le rapport montre la contre-vérification et garde les réfutées", () => {
  const text = technicalReport("p", "d", [{ ...finding, verdict: "false_positive", exploitability: "refuted", check: { attacker: "", reason: "limité à 5", file: "src/directory.ts", proof: "attempts > 5" } }], []);
  expect(text).toContain("Écartées (1)");
  expect(text).toContain("réfutée");
  expect(text).toContain("    attempts > 5");
});

test("reconnaît les fonctions génératrices, et une ligne piégée ne ralentit pas la recherche", () => {
  const one = (text: string) => new Lookup(new Map([["a.ts", text]])).find(["cible"]);
  for (const text of ["function cible() {", "function* cible() {", "function *cible() {", "export const cible = 1"]) {
    expect(one(`appel();\n${text}`)[0]?.line, text).toBe(1);
  }
  const piege = `cible function${" ".repeat(200_000)}x`;
  const debut = performance.now();
  one(piege);
  one(Array.from({ length: 400 }, () => `cible function${" ".repeat(1_900)}x`).join("\n"));
  expect(performance.now() - debut).toBeLessThan(500);
});

test("n'envoie pas deux fois un code déjà présent dans le contexte", async () => {
  const files = new Map([["a.ts", `import { lire } from "./b.js";\nexport function route(id) {\n  return lire(id);\n}`], ["b.ts", `export function lire(id) {\n  return base[id];\n}`]]);
  const { ask, sent } = answers(result({}));
  await verify(files, [{ ...finding, file: "a.ts", line: 3, evidence: "return lire(id);" }], ask);
  expect(JSON.stringify(sent[0].context)).toContain("base[id]");
  expect(sent[0].excerpts).toEqual([]);
});

test("trouve la fonction qui contient la faille et celles qu'elle appelle", () => {
  const source = `class S {\n  autre() { pasIci(); }\n  async list(user) {\n    if (user) {\n      const q = filtre(user);\n      return this.repo.chercher(q);\n    }\n  }\n}`;
  expect(neighbours(source, [{ ...finding, line: 6, evidence: "chercher(q)" }])).toEqual({ callers: ["list"], callees: ["chercher", "filtre"] });
  const debut = performance.now();
  neighbours(`${"async ".repeat(50_000)}\n`.repeat(20), [{ ...finding, line: 10 }]);
  expect(performance.now() - debut).toBeLessThan(500);
});
