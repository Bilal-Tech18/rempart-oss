import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { expect, onTestFinished, test } from "vitest";
import { changedLines, changesSince, onlyChanged, shorten, toReview } from "../src/audit/diff.js";
import { reviewerWith, type Ask } from "../src/audit/engines.js";
import { clientReport } from "../src/audit/report.js";
import type { Finding } from "../src/audit/types.js";

const finding = (file: string, line?: number, evidence = ""): Finding => ({ id: "IA1", source: "ia", rule: "r", title: "t", severity: "high", file, ...(line ? { line } : {}), verdict: "confirmed", explanation: "", fix: "", evidence });

async function repo() {
  const root = await mkdtemp(join(tmpdir(), "rempart-diff-test-"));
  onTestFinished(() => rm(root, { recursive: true, force: true }));
  const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", ...args], { cwd: root, encoding: "utf8" });
  const write = async (files: Record<string, string>) => { for (const [f, s] of Object.entries(files)) { await mkdir(dirname(join(root, f)), { recursive: true }); await writeFile(join(root, f), s); } };
  const commit = (m: string) => { git("add", "-A"); git("commit", "-qm", m); };
  git("init", "-q", "-b", "main");
  return { root, git, write, commit };
}

test("compare au départ de la branche : modifiés, renommés, supprimés, non commités", async () => {
  const { root, git, write, commit } = await repo();
  const long = Array.from({ length: 20 }, (_, i) => `const v${i} = ${i};`).join("\n");
  await write({ "a.ts": "1", "b.ts": "1", "sup.ts": "1", "vieux.ts": long, "é x.ts": "1" });
  commit("base");
  git("checkout", "-qb", "travail");
  await write({ "a.ts": "2", "é x.ts": "2" });
  git("rm", "-q", "sup.ts"); git("mv", "vieux.ts", "neuf.ts");
  commit("travail");
  git("checkout", "-q", "main"); await write({ "b.ts": "ailleurs" }); commit("main avance"); git("checkout", "-q", "travail");
  await write({ "pas-commite.ts": "1" });
  const c = await changesSince(root, "main");
  expect([...c.files].sort()).toEqual([["a.ts", "a.ts"], ["neuf.ts", "vieux.ts"], ["pas-commite.ts", undefined], ["é x.ts", "é x.ts"]]);
  expect(c.removed).toEqual(["sup.ts"]);
  await expect(changesSince(root, "absente")).rejects.toThrow("introuvable");
  await expect(changesSince(root, "--output=/tmp/x")).rejects.toThrow("introuvable");
});

test("relit un fichier dont le contrôle a disparu, pas un simple composant", () => {
  const sources = new Map([["garde.ts", "export const ok = true;"], ["vue.tsx", `"use client";\nexport const V = 1;`], ["route.ts", `app.post("/x", h);`], ["autre.ts", `app.post("/y", h);`]]);
  const changes = { commit: "c", removed: [], files: new Map<string, string | undefined>([["garde.ts", "garde.ts"], ["vue.tsx", undefined], ["route.ts", "route.ts"], ["README.md", "README.md"]]) };
  expect(toReview(changes, sources, [])).toEqual({ files: ["route.ts", "garde.ts"], skipped: ["vue.tsx"] });
});

test("situe une faille par rapport aux lignes modifiées, suppression comprise", () => {
  const patch = "@@ -1,4 +1,4 @@\n a\n-verifier();\n b\n+c\n d\n";
  expect([...changedLines(patch)].sort()).toEqual([1, 2, 3]);
  const changes = { commit: "c", removed: [], files: new Map<string, string | undefined>([["a.ts", "a.ts"], ["neuf.ts", undefined]]) };
  const out = onlyChanged([finding("a.ts", 3), finding("a.ts", 4), finding("a.ts"), finding("neuf.ts", 9), finding("intact.ts", 1)], changes, new Map([["a.ts", patch]]));
  expect(out.map((f) => [f.file, f.changed])).toEqual([["a.ts", true], ["a.ts", false], ["a.ts", undefined], ["neuf.ts", true]]);
});

test("l'IA ne reçoit la différence et sa consigne qu'avec --diff", async () => {
  const sent: Array<{ system: string; payload: object }> = [];
  const reviewer = reviewerWith((async (system: string, payload: object) => { sent.push({ system, payload }); return { results: [] }; }) as unknown as Ask);
  await reviewer("a", "s", [], []);
  await reviewer("a", "s", [], [], undefined, "@@ -1 +0,0 @@\n-x");
  expect(sent[0]!.payload).not.toHaveProperty("change");
  expect(sent[0]!.system).not.toContain("« change »");
  expect(sent[1]!.payload).toHaveProperty("change");
  expect(sent[1]!.system).toContain("« change »");
  expect(shorten("ligne\n".repeat(9_000)).length).toBeLessThan(20_100);
});

test("le rapport client annonce un audit limité", () => {
  expect(clientReport("p", "d", [], [], "Audit limité aux 2 fichier(s)")).toContain("Audit limité aux 2 fichier");
});
