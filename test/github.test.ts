import { expect, test } from "vitest";
import { prSummary, sarif } from "../src/audit/github.js";
import type { Finding } from "../src/audit/types.js";

const f = (o: Partial<Finding>): Finding => ({ id: "IA1", source: "ia", rule: "revue-ia", title: "IDOR", severity: "high", file: "app/[id]/a b.ts", line: 3, verdict: "confirmed", explanation: "e", fix: "c", evidence: "db.get(id)", ...o });

test("SARIF : écarte ce qui est réfuté ou déjà jugé", () => {
  const out = sarif([f({}), f({ verdict: "needs_review" }), f({ verdict: "false_positive" }), f({ decision: { status: "acceptée", reason: "r", date: "d" } })]) as { runs: { results: { level: string; locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }[] }[] };
  expect(out.runs[0]!.results.map((r) => r.level)).toEqual(["error", "note"]);
  expect(out.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri).toBe("app/%5Bid%5D/a%20b.ts");
});

test("résumé de PR : sépare l'ancien, neutralise le HTML et reste sous la limite de GitHub", () => {
  const text = prSummary([f({ changed: true, title: "neuve <img src=x>" }), f({ changed: false, title: "vieille" })], [{ name: "trivy", status: "failed", detail: "" }]);
  expect(text).toContain("1 point(s) à regarder");
  expect(text).toMatch(/plus ancien[\s\S]*vieille/);
  expect(text).not.toContain("<img");
  expect(text).toContain("Audit incomplet");
  expect(prSummary(Array.from({ length: 300 }, () => f({ explanation: "x".repeat(900) })), []).length).toBeLessThan(65_000);
  expect(prSummary([f({ title: "@Throttle sans garde", evidence: "@Throttle()" })], [])).not.toMatch(/@\w/);
  expect(prSummary([f({ title: "doute", severity: "critical", verdict: "needs_review" }), f({ title: "sûre", severity: "low" })], [])).toMatch(/sûre[\s\S]*doute/);
  expect(prSummary([], [])).toContain("Rien à signaler");
});
