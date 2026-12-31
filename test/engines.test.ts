import { writeFile } from "node:fs/promises";
import { expect, test } from "vitest";
import { claudeCodeAsk, codexAsk, reviewerWith, subscriptionEnv, type Exec } from "../src/audit/engines.js";
import { run } from "../src/audit/scanners.js";

const reviewerWithClaude = (exec: Exec) => reviewerWith(claudeCodeAsk(exec));
const reviewerWithCodex = (exec: Exec) => reviewerWith(codexAsk(exec));
const ok = { code: 0, stdout: "", stderr: "", missing: false };
const empty = { results: [] };

test("l'abonnement n'est jamais remplacé par une clé API", () => {
  expect(subscriptionEnv({ PATH: "/bin", ANTHROPIC_API_KEY: "a", ANTHROPIC_BASE_URL: "b", OPENAI_API_KEY: "c", CODEX_API_KEY: "d", CLAUDECODE: "1", CLAUDE_CONFIG_DIR: "/c", CLAUDE_CODE_OAUTH_TOKEN: "t" }))
    .toEqual({ PATH: "/bin", CLAUDE_CONFIG_DIR: "/c", CLAUDE_CODE_OAUTH_TOKEN: "t" });
});

test("claude : aucun outil, code transmis par stdin, hors du dépôt", async () => {
  let call: Parameters<Exec> | undefined;
  const reviewer = reviewerWithClaude(async (...a) => { call = a; return { ...ok, stdout: JSON.stringify({ structured_output: empty }) }; });
  expect(await reviewer("a.js", "CODE_SOURCE", [], [])).toEqual(empty);
  const [, args, cwd, opts] = call!;
  expect(args[args.indexOf("--tools") + 1]).toBe("");
  expect(args.join(" ")).not.toContain("CODE_SOURCE");
  expect(opts?.input).toContain("CODE_SOURCE");
  expect(cwd).not.toBe(process.cwd());
});

test("claude : une erreur ou un format invalide est un échec, pas un résultat vide", async () => {
  const answer = (o: object) => reviewerWithClaude(async () => ({ ...ok, stdout: JSON.stringify(o) }))("a", "b", [], []);
  await expect(answer({ is_error: true, result: "quota", structured_output: empty })).rejects.toThrow("quota");
  await expect(answer({ result: "texte" })).rejects.toThrow("inutilisable");
  await expect(answer({ structured_output: { results: [{ id: 1 }] } })).rejects.toThrow();
  await expect(reviewerWithClaude(async () => ({ ...ok, code: -1, missing: true }))("a", "b", [], [])).rejects.toThrow("pas installé");
});

test("codex : lecture seule, réponse lue dans le fichier de sortie", async () => {
  let args: string[] = [];
  const reviewer = reviewerWithCodex(async (_c, a) => { args = a; await writeFile(a[a.indexOf("--output-last-message") + 1]!, JSON.stringify(empty)); return ok; });
  expect(await reviewer("a.js", "x", [], [])).toEqual(empty);
  expect(args[args.indexOf("--sandbox") + 1]).toBe("read-only");
});

test("run transmet stdin", async () => {
  expect((await run("cat", [], "/", { input: "é".repeat(100_000) })).stdout).toHaveLength(100_000);
});
