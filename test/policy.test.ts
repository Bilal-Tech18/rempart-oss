import { expect, test } from "vitest";
import type { Ask } from "../src/audit/engines.js";
import { accessPolicy, BREACH_SYSTEM, findBreaches, POLICY_SYSTEM } from "../src/audit/policy.js";
import type { Finding } from "../src/audit/types.js";

const code = `app.post("/regles", async (req) => {\n  const user = await requireUser(req);\n  return db.rule.create({ data: { userId: user.id, tool: req.body.tool } });\n});`;
const sources = new Map([["src/regles.ts", code], ["src/couleurs.ts", "export const bleu = 1;"]]);
const hit = (over: object = {}) => ({ id: null, title: "Règle automatique sans droit", severity: "high", verdict: "confirmed", evidence: "tool: req.body.tool", explanation: "Enfreint la règle 1", fix: "", edits: [], ...over });
const fake = (results: object[], rules = ["Seul un admin lit les mails"]): { ask: Ask; sent: { system: string; payload: any }[] } => {
  const sent: { system: string; payload: any }[] = [];
  return { sent, ask: async (system, payload, schema) => { sent.push({ system, payload }); return schema.parse(system === POLICY_SYSTEM ? { rules } : { results }); } };
};
const known = { id: "IA1", source: "ia", rule: "revue-ia", title: "Déjà vue", severity: "low", file: "src/regles.ts", verdict: "confirmed", explanation: "e", fix: "" } as Finding;

test("ajoute les contournements, sans toucher aux failles déjà trouvées", async () => {
  const { ask, sent } = fake([hit()]);
  const { findings, coverage } = await findBreaches(sources, ["src/regles.ts", "src/absent.ts"], [known], ask);
  expect(findings[0]).toBe(known);
  expect(findings[1]).toMatchObject({ id: "PO1", source: "ia", rule: "politique-acces", file: "src/regles.ts", line: 3, verdict: "confirmed" });
  expect(coverage.status).toBe("ok");
  // Seulement les fichiers demandés et lisibles.
  expect(sent.filter((s) => s.system === BREACH_SYSTEM).map((s) => s.payload.file)).toEqual(["src/regles.ts"]);
  expect(sent[1]!.payload).toMatchObject({ policy: "- Seul un admin lit les mails", known: [{ title: "Déjà vue" }] });
});

test("une citation inventée reste à vérifier, et un avis favorable n'est pas une faille", async () => {
  const { findings } = await findBreaches(sources, ["src/regles.ts"], [], fake([hit({ evidence: "code inventé ici" }), hit({ verdict: "false_positive" })]).ask);
  expect(findings).toHaveLength(1);
  expect(findings[0]).toMatchObject({ verdict: "needs_review", evidence: "" });
});

test("un échec se voit et ne perd aucune faille", async () => {
  const { findings, coverage } = await findBreaches(sources, ["src/regles.ts"], [known], async () => { throw new Error("quota"); });
  expect(findings).toEqual([known]);
  expect(coverage).toMatchObject({ status: "failed", detail: "quota" });
});

test("la politique tient dans sa limite", async () => {
  expect((await accessPolicy(sources, fake([], Array(25).fill("x".repeat(900))).ask)).length).toBeLessThanOrEqual(6_000);
});
