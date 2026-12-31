import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { expect, onTestFinished, test } from "vitest";
import { applyDecisions, blockAt, decide, loadDecisions, saveDecision } from "../src/audit/decisions.js";
import type { Ask } from "../src/audit/engines.js";
import { clientReport, technicalReport } from "../src/audit/report.js";
import type { Finding } from "../src/audit/types.js";

const CODE = `const db = open();

export async function lire(id: string) {
  const x = 1;
  if (x) {
    return db.find(id);
  }
}

export async function autre() {
  return 2;
}
`;
const finding = (o: Partial<Finding> = {}): Finding => ({ id: "IA1", source: "ia", rule: "revue-ia", title: "IDOR", severity: "high", file: "a.ts", line: 6, verdict: "confirmed", explanation: "e", fix: "f", ...o });
const yes = (async (_s: string, p: { alerts: { id: string; possible: number[] }[] }) => ({ matches: p.alerts.map((a) => ({ finding: a.id, decision: a.possible[0]! })) })) as unknown as Ask;
async function dir(files: Record<string, string>) {
  const root = await mkdtemp(join(tmpdir(), "rempart-decisions-test-"));
  onTestFinished(() => rm(root, { recursive: true, force: true }));
  const write = async (f: string, s: string) => { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), s); };
  for (const [f, s] of Object.entries(files)) await write(f, s);
  return { root, write };
}
const judged = async (root: string, f: Finding, ask?: Ask) => (await applyDecisions(root, [f], await loadDecisions(root), ask)).findings[0]!.decision?.status;

test("isole la fonction qui contient la ligne", () => {
  expect(blockAt(CODE, 6)).toBe(CODE.split("\n").slice(2, 7).join("\n"));
  expect(blockAt(CODE, 1)).toBe("const db = open();");
  const nest = `class A {\n  @UseGuards(G)\n  @Get("x")\n  async lire(\n    id: string,\n  ) {\n    return 1;\n  }\n\n  b() {\n    return 2;\n  }\n}`;
  expect(blockAt(nest, 7)).toContain("@UseGuards(G)");
  expect(blockAt(nest, 7)).not.toContain("return 2");
  const py = `@router.get("/x")\nasync def lire(id: str):\n    if id:\n        return db(id)\n\ndef autre():\n    return 2\n`;
  expect(blockAt(py, 4)).toContain("async def lire");
  expect(blockAt(py, 4)).not.toContain("autre");
});

test("une décision tient si le reste du fichier change, pas si son code change", async () => {
  const { root, write } = await dir({ "a.ts": CODE });
  await saveDecision(root, await decide(root, finding(), "fausse", "id public", "2026-12-28"));
  expect(await judged(root, finding({ title: "Accès sans contrôle" }), yes)).toBe("fausse");
  await write("a.ts", `// ajout\n${CODE.replace("return 2", "return 3")}`);
  expect(await judged(root, finding({ line: 7 }), yes)).toBe("fausse");
  await write("a.ts", CODE.replace("const x = 1;", "const x = 2;"));
  expect(await judged(root, finding(), yes)).toBeUndefined();
});

test("une alerte revient si elle est plus grave, si la preuve disparaît ou sans rapprochement possible", async () => {
  const { root, write } = await dir({ "a.ts": CODE, "garde.ts": "verifier(id);" });
  const f = finding({ check: { attacker: "", reason: "", file: "garde.ts", proof: "verifier(id);" } });
  await saveDecision(root, await decide(root, f, "fausse", "gardé", "2026-12-28"));
  expect(await judged(root, finding(), yes)).toBe("fausse");
  expect(await judged(root, finding({ severity: "critical" }), yes)).toBeUndefined();
  expect(await judged(root, finding())).toBeUndefined();
  expect(await judged(root, finding(), (async () => { throw new Error("panne"); }) as unknown as Ask)).toBeUndefined();
  expect(await judged(root, finding(), (async () => ({ matches: [{ finding: "IA1", decision: 7 }] })) as unknown as Ask)).toBeUndefined();
  await write("garde.ts", "");
  expect(await judged(root, finding(), yes)).toBeUndefined();
});

test("une règle de scanner se passe de l'IA, une nouvelle CVE revient", async () => {
  const { root } = await dir({ "a.ts": CODE, "package-lock.json": "{}" });
  const s = finding({ source: "semgrep", rule: "r1" });
  await saveDecision(root, await decide(root, s, "acceptée", "ok", "2026-12-28"));
  expect(await judged(root, s)).toBe("acceptée");
  const cve = finding({ source: "trivy", rule: "CVE-1", title: "hono : x", file: "package-lock.json" });
  delete cve.line;
  await saveDecision(root, await decide(root, cve, "acceptée", "non atteint", "2026-12-28"));
  expect(await judged(root, cve)).toBe("acceptée");
  expect(await judged(root, { ...cve, rule: "CVE-1, CVE-2" })).toBeUndefined();
});

test("exige une raison, un état connu et un fichier de décisions valide", async () => {
  const { root, write } = await dir({ "a.ts": CODE });
  await expect(decide(root, finding(), "fausse", " ", "d")).rejects.toThrow("raison");
  await expect(decide(root, finding(), "bof", "r", "d")).rejects.toThrow("fausse ou acceptee");
  await expect(decide(root, finding({ evidence: "absent();" }), "fausse", "r", "d")).rejects.toThrow("a changé");
  await write(".rempart/decisions.json", "[{}]");
  await expect(loadDecisions(root)).rejects.toThrow("invalide");
});

test("les rapports gardent la trace des décisions", () => {
  const f = finding({ decision: { status: "acceptée", reason: "outil interne", date: "2026-12-28" } });
  const text = technicalReport("p", "d", [f], []);
  expect(text).toContain("## Failles confirmées (0)");
  expect(text).toContain("## Déjà jugées par une personne (1)");
  expect(clientReport("p", "d", [f], [])).toContain("## Risques acceptés");
});
