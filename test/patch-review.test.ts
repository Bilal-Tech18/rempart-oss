import { expect, test } from "vitest";
import type { Ask } from "../src/audit/engines.js";
import { reviewPatches } from "../src/audit/patch-review.js";
import type { Finding } from "../src/audit/types.js";

const sources = new Map([["a.ts", "lire(id);\nautre();\n"]]);
const f = (id: string, o: Partial<Finding> = {}): Finding => ({ id, source: "ia", rule: "revue-ia", title: "t", severity: "high", file: "a.ts", verdict: "confirmed", explanation: "", fix: "", edits: [{ old_text: "lire(id);", new_text: "garde(id); lire(id);" }], ...o });
const answer = (...results: object[]): Ask => (async () => ({ results })) as unknown as Ask;

test("retire un patch qui casse le code, garde la faille et la raison", async () => {
  const { findings } = await reviewPatches(sources, [f("IA1"), f("IA2")], answer({ id: "IA1", status: "broken", reason: "garde n'existe pas", quote: "garde(id);" }, { id: "IA2", status: "ok", reason: "", quote: "" }));
  expect(findings[0]).toMatchObject({ id: "IA1", verdict: "confirmed", edits: [], patchReview: { status: "broken" } });
  expect(findings[1]!.edits).toHaveLength(1);
});

test("un reproche sans extrait réel ne retire rien, une panne non plus", async () => {
  const vague = await reviewPatches(sources, [f("IA1")], answer({ id: "IA1", status: "broken", reason: "r", quote: "inventé()" }));
  expect(vague.findings[0]).toMatchObject({ patchReview: { status: "incomplete" } });
  expect(vague.findings[0]!.edits).toHaveLength(1);
  const down = await reviewPatches(sources, [f("IA1")], (async () => { throw new Error("panne"); }) as unknown as Ask);
  expect(down.findings).toEqual([f("IA1")]);
  expect(down.coverage.status).toBe("failed");
});

test("ne relit pas un patch inapplicable, réfuté ou déjà jugé", async () => {
  let calls = 0;
  const ask = (async () => { calls++; return { results: [] }; }) as unknown as Ask;
  await reviewPatches(sources, [f("1", { edits: [{ old_text: "absent", new_text: "x" }] }), f("2", { verdict: "false_positive" }), f("3", { decision: { status: "fausse", reason: "r", date: "d" } })], ask);
  expect(calls).toBe(0);
});
