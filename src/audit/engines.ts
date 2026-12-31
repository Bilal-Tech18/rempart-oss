import Anthropic from "@anthropic-ai/sdk";
import { betaZodOutputFormat } from "@anthropic-ai/sdk/helpers/beta/zod";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { z } from "zod";
import { DIFF_RULE, Review, SECOND_SYSTEM, SYSTEM, type Reviewer } from "./ai.js";
import { run, type RunResult } from "./scanners.js";

export const MODEL = "claude-opus-5-6";
export const ENGINES = ["claude", "codex", "api"] as const;
export type Engine = (typeof ENGINES)[number];
export type Exec = typeof run;

export const NOTICE: Record<Engine, string> = {
  claude: `Claude Code, ${MODEL}, avec votre abonnement. Le code est envoyé à Anthropic.`,
  codex: "Codex, avec votre abonnement ChatGPT. Le code est envoyé à OpenAI.",
  api: `API Anthropic, ${MODEL}, facturée. Le code est envoyé à Anthropic.`,
};

/** Une question au modèle, une réponse au format imposé. Le modèle n'a aucun outil. */
export type Ask = <T>(system: string, payload: unknown, schema: z.ZodType<T>, meter?: (usage: Usage) => void) => Promise<T>;
/** Tokens d'un appel, et son prix s'il passait par l'API. */
export interface Usage { input: number; output: number; cost: number }

const jsonSchema = (schema: z.ZodType): string => JSON.stringify(z.toJSONSchema(schema, { target: "draft-7" }));

/** Sans clé API dans l'environnement, la CLI utilise l'abonnement au lieu de facturer l'API. */
export function subscriptionEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(env).filter(([k]) =>
    !/^(?:ANTHROPIC_|OPENAI_|CODEX_API_KEY$|CODEX_ACCESS_TOKEN$|CLAUDECODE$|CLAUDE_CODE_|CLAUDE_EFFORT$|CLAUDE_PID$)/.test(k) || k === "CLAUDE_CODE_OAUTH_TOKEN"));
}

function check(r: RunResult, name: string): void {
  if (r.missing) throw new Error(`${name} n'est pas installé`);
  if (r.code !== 0) throw new Error(`${name} a échoué (code ${r.code}) : ${(r.stderr.trim() || r.stdout.trim()).slice(-200)}`);
}

/** Chaque appel part d'un dossier vide : la CLI ne charge aucune configuration du dépôt audité. */
async function inEmptyDir<T>(work: (dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "rempart-ia-"));
  try { return await work(dir); } finally { await rm(dir, { recursive: true, force: true }); }
}

export function claudeCodeAsk(exec: Exec = run): Ask {
  return (system, payload, schema, meter) => inEmptyDir(async (dir) => {
    const r = await exec("claude", [
      "-p", "--safe-mode", "--strict-mcp-config", "--no-session-persistence", "--tools", "",
      "--model", MODEL, "--effort", "high", "--system-prompt", system, "--output-format", "json", "--json-schema", jsonSchema(schema),
    ], dir, { input: JSON.stringify(payload), env: subscriptionEnv() });
    let out: { is_error?: boolean; result?: string; structured_output?: unknown; total_cost_usd?: number; usage?: Record<string, number> } = {};
    try { out = JSON.parse(r.stdout) as typeof out; } catch { /* pas de JSON : le code de sortie ou le format le dira */ }
    const u = out.usage;
    if (u) meter?.({ input: (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0), output: u.output_tokens ?? 0, cost: out.total_cost_usd ?? 0 });
    // Le message utile (limite atteinte, connexion perdue) est dans le JSON, pas dans stderr.
    if (r.code !== 0 && out.result) throw new Error(`claude a échoué : ${String(out.result).slice(0, 200)}`);
    check(r, "claude");
    if (out.is_error || !out.structured_output) throw new Error(`réponse inutilisable : ${String(out.result).slice(0, 200)}`);
    return schema.parse(out.structured_output);
  });
}

export function codexAsk(exec: Exec = run): Ask {
  return (system, payload, schema) => inEmptyDir(async (dir) => {
    const format = join(dir, "schema.json"), answer = join(dir, "answer.json");
    await writeFile(format, jsonSchema(schema));
    const r = await exec("codex", [
      "exec", "--sandbox", "read-only", "--ignore-user-config", "--ephemeral", "--skip-git-repo-check",
      "--output-schema", format, "--output-last-message", answer, "-",
    ], dir, { input: `${system}\nN'exécute aucune commande et ne lis aucun fichier : tout est ci-dessous.\n\n${JSON.stringify(payload)}`, env: subscriptionEnv() });
    check(r, "codex");
    return schema.parse(JSON.parse(await readFile(answer, "utf8")));
  });
}

export function apiAsk(client = new Anthropic()): Ask {
  return async (system, payload, schema, meter) => {
    const response = await client.beta.messages.parse({
      model: MODEL,
      max_tokens: 16_000,
      betas: ["server-side-fallback-2026-07-01"],
      fallbacks: "default",
      system,
      messages: [{ role: "user", content: JSON.stringify(payload) }],
      output_config: { effort: "high", format: betaZodOutputFormat(schema) },
    });
    const u = response.usage;
    meter?.({ input: u.input_tokens + (u.cache_creation_input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0), output: u.output_tokens, cost: 0 });
    if (response.stop_reason !== "end_turn" || !response.parsed_output) throw new Error(`réponse inutilisable (${response.stop_reason})`);
    return response.parsed_output;
  };
}

export const askFor = (engine: Engine): Ask => (engine === "claude" ? claudeCodeAsk() : engine === "codex" ? codexAsk() : apiAsk());

export const reviewerWith = (ask: Ask): Reviewer => (file, source, findings, context, known, change) =>
  ask(`${known ? SECOND_SYSTEM : SYSTEM}${change ? DIFF_RULE : ""}`, { file, ...(known ? { known } : {}), alerts: findings.map(({ id, rule, line, explanation }) => ({ id, rule, line, explanation })), source, context, ...(change ? { change } : {}) }, Review);
