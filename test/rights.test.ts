import { expect, test } from "vitest";
import type { Ask } from "../src/audit/engines.js";
import { compareRights, outline, outlines } from "../src/audit/rights.js";
import type { Finding } from "../src/audit/types.js";

const A = `"use server";\nexport async function supprimer(id: string) {\n  await requireAdmin();\n  const texte = "x".padEnd(3);\n  await db.payment.delete({ where: { id } });\n}\n`;
const B = `"use server";\nexport async function modifier(id: string) {\n  await db.payment.update({ where: { id } });\n}\n`;
const sources = new Map([["app/web/a.ts", A], ["app/web/b.ts", B], ["app/web/vue.tsx", `"use client";\nconst isAdmin = true;`]]);
const gap = { title: "Modification sans contrôle", severity: "high", file: "app/web/b.ts", evidence: "await db.payment.update({ where: { id } });", peer_file: "app/web/a.ts", peer: "await requireAdmin();", explanation: "e", fix: "f" };
const answer = (...results: object[]): Ask => (async () => ({ results })) as unknown as Ask;

test("le résumé garde contrôles et accès aux données, signale ce qui est retiré", () => {
  const text = outline(A);
  expect(text).toContain("await requireAdmin();\n…\n  await db.payment.delete");
  expect(text).not.toContain("padEnd");
  expect(outline("  requireAdmin(userId);\n".repeat(2_000)).length).toBeLessThan(9_100);
});

test("compare les actions, pas l'interface", () => {
  expect(outlines(sources).flat().map((o) => o.file)).toEqual(["app/web/a.ts", "app/web/b.ts"]);
});

test("un écart exige les deux extraits, et reste à vérifier", async () => {
  const { findings, coverage } = await compareRights(sources, [], answer(gap, { ...gap, peer: "await inventé();" }, { ...gap, file: "absent.ts" }));
  expect(findings).toHaveLength(1);
  expect(findings[0]).toMatchObject({ id: "DR1", file: "app/web/b.ts", line: 3, verdict: "needs_review", rule: "comparaison-droits" });
  expect(coverage.detail).toContain("2 sans preuve");
});

test("envoie les failles connues, et une panne ne perd rien", async () => {
  const known = { id: "IA1", source: "ia", rule: "r", title: "déjà vue", severity: "low", file: "app/web/a.ts", verdict: "confirmed", explanation: "", fix: "" } as Finding;
  let sent: unknown;
  await compareRights(sources, [known], (async (_: string, p: unknown) => { sent = p; return { results: [] }; }) as unknown as Ask);
  expect(sent).toMatchObject({ known: [{ title: "déjà vue" }] });
  const down = await compareRights(sources, [known], (async () => { throw new Error("panne"); }) as unknown as Ask);
  expect(down.findings).toEqual([known]);
  expect(down.coverage.status).toBe("failed");
});
