import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, test } from "vitest";
import { review, type ReviewResult } from "../src/audit/ai.js";
import { readInside } from "../src/audit/files.js";
import { writePatches } from "../src/audit/patch.js";
import { clientReport, technicalReport } from "../src/audit/report.js";
import { parseGitleaks, parseNpmAudit, parseSemgrep } from "../src/audit/scanners.js";
import type { Finding } from "../src/audit/types.js";

const SOURCE = `app.get("/invoice/:id", (req, res) => {\n  res.json(db.invoice(req.params.id));\n});\nconst key = "super-secret-value";\n`;
let root: string;
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "rempart-test-"));
  execFileSync("git", ["init", "-q"], { cwd: root });
  await writeFile(join(root, "app.js"), SOURCE);
});
afterEach(() => rm(root, { recursive: true, force: true }));

const result = (over: Partial<ReviewResult["results"][number]>): ReviewResult => ({ results: [{
  id: null, title: "IDOR", severity: "high", verdict: "confirmed", evidence: "res.json(db.invoice(req.params.id));", explanation: "x", fix: "y",
  edits: [{ old_text: "db.invoice(req.params.id)", new_text: "db.invoiceOf(req.user.id, req.params.id)" }], ...over,
}] });

test("garde une faille prouvée et propose un patch sans toucher au projet", async () => {
  const { findings } = await review(root, [], async () => result({}), 5);
  expect(findings[0]).toMatchObject({ id: "IA1", verdict: "confirmed", line: 2 });
  const out = join(root, "rempart-report");
  expect(await writePatches(root, out, findings)).toBe(1);
  expect(await readFile(join(root, "app.js"), "utf8")).toBe(SOURCE);
  execFileSync("git", ["apply", join(out, "patches/IA1.patch")], { cwd: root });
  expect(await readFile(join(root, "app.js"), "utf8")).toContain("invoiceOf");
});

test("une preuve inventée ne peut ni confirmer ni écarter", async () => {
  const semgrep: Finding = { id: "R1", source: "semgrep", rule: "r", title: "t", severity: "high", file: "app.js", line: 2, verdict: "needs_review", explanation: "", fix: "" };
  for (const verdict of ["confirmed", "false_positive"] as const) {
    const { findings } = await review(root, [semgrep], async () => result({ id: "R1", verdict, evidence: "ligne qui n'existe pas" }), 5);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ id: "R1", verdict: "needs_review", edits: [] });
  }
});

test("masque les secrets avant l'envoi", async () => {
  const leak: Finding = { id: "R1", source: "gitleaks", rule: "k", title: "t", severity: "high", file: "app.js", line: 4, verdict: "needs_review", explanation: "", fix: "" };
  let sent = "";
  await review(root, [leak], async (_f, source) => { sent = source; return { results: [] }; }, 5);
  expect(sent).toContain("req.params.id");
  expect(sent).not.toContain("super-secret-value");
});

test("ne lit ni lien symbolique ni fichier hors du dépôt", async () => {
  await symlink("/etc/hostname", join(root, "lien.js"));
  expect(await readInside(root, "lien.js")).toBeUndefined();
  expect(await readInside(root, "../../etc/hostname")).toBeUndefined();
  expect(await readInside(root, "app.js")).toBe(SOURCE);
});

test("un échec de l'IA apparaît dans la couverture", async () => {
  const { coverage } = await review(root, [], async () => { throw new Error("refusal"); }, 5);
  expect(coverage).toMatchObject({ status: "failed" });
  expect(clientReport("x", "2026-01-01", [], [coverage])).toContain("Ce bilan est partiel");
});

test("lit les formats des scanners", () => {
  expect(parseSemgrep(JSON.stringify({ results: [{ check_id: "a.b.sqli", path: "x.js", start: { line: 3 }, extra: { severity: "ERROR", message: "m" } }] }), "/r")[0])
    .toMatchObject({ title: "sqli", severity: "high", line: 3 });
  expect(parseGitleaks(JSON.stringify([{ RuleID: "aws", File: "/r/a.js", StartLine: 1, Secret: "REDACTED" }]), "/r")[0]).toMatchObject({ file: "a.js" });
  expect(() => parseNpmAudit(JSON.stringify({ error: { summary: "hors ligne" } }))).toThrow("hors ligne");
});

test("le rapport neutralise le HTML et le Markdown", () => {
  const f: Finding = { id: "R1", source: "s", rule: "r", title: "<img src=x> [a](b)", severity: "low", verdict: "confirmed", explanation: "", fix: "" };
  const text = technicalReport("p", "d", [f], []);
  expect(text).not.toContain("<img");
  expect(text).not.toContain("[a](b)");
});

test("avec --diff, le rapport sépare les défauts plus anciens", () => {
  const f = (id: string, changed?: boolean) => ({ id, source: "ia", rule: "r", title: `titre ${id}`, severity: "high", verdict: "confirmed", explanation: "", fix: "", ...(changed === undefined ? {} : { changed }) }) as Finding;
  const text = technicalReport("p", "2026-01-01", [f("A", true), f("B", false), f("C")], []);
  expect(text).toContain("## Failles confirmées (2)");
  expect(text.indexOf("titre B")).toBeGreaterThan(text.indexOf("mêmes fichiers (1)"));
  expect(technicalReport("p", "2026-01-01", [f("A")], [])).not.toContain("plus anciennes");
});
