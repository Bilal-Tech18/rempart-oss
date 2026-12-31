import { createHash, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { z } from "zod";
import type { Ask } from "./engines.js";
import type { Trace } from "./trace.js";

const KEEP_MS = 7 * 24 * 3600_000;
const DELAYS = [2_000, 10_000];
/** Réessayer ne sert à rien : il faut attendre, payer ou installer. */
const LIMIT = /(?:usage|session|weekly|hourly|spend|rate)[ -]limit|hit your .{0,20}limit|limit reached|credit balance|quota/i;
const FATAL = /n'est pas installé|not logged in|\/login|authentication/i;

/** Hors du dépôt audité : un dépôt piégé ne peut pas fournir de fausses réponses. */
export const resumeDir = (root: string, env: NodeJS.ProcessEnv = process.env): string =>
  join(env.XDG_CACHE_HOME || join(homedir(), ".cache"), "rempart", createHash("sha256").update(root).digest("hex").slice(0, 16));

export interface Session { ask: Ask; saved: () => number; close: (complete: boolean) => Promise<void> }

/**
 * Garde chaque réponse de l'IA dès son arrivée, et réessaie les appels ratés.
 * La clé est le contenu exact de la question : un fichier modifié depuis est relu.
 */
export async function openSession(base: Ask, engine: string, dir: string, trace: Trace, delays = DELAYS): Promise<Session> {
  const age = await stat(dir).then((s) => Date.now() - s.mtimeMs, () => 0);
  if (age > KEEP_MS) await rm(dir, { recursive: true, force: true });
  await mkdir(dir, { recursive: true, mode: 0o700 });
  let saved = 0, stopped = "";

  const ask: Ask = (system, payload, schema) => trace.span(String((payload as { file?: string }).file ?? "tous les résultats"), async (span) => {
    const key = createHash("sha256").update(JSON.stringify([engine, system, payload, z.toJSONSchema(schema)])).digest("hex");
    const path = join(dir, `${key}.json`);
    const known = await readFile(path, "utf8").then((t) => schema.safeParse(JSON.parse(t)), () => undefined).catch(() => undefined);
    if (known?.success) { span.cached = true; saved++; return known.data; }
    for (let attempt = 0; ; attempt++) {
      if (stopped) throw new Error(stopped);
      span.tries = attempt + 1;
      try {
        const answer = await base(system, payload, schema, (usage) => {
          span.usage = { input: (span.usage?.input ?? 0) + usage.input, output: (span.usage?.output ?? 0) + usage.output, cost: (span.usage?.cost ?? 0) + usage.cost };
        });
        const temp = `${path}.${randomUUID()}`;
        await writeFile(temp, JSON.stringify(answer), { mode: 0o600 });
        await rename(temp, path);
        saved++;
        return answer;
      } catch (e) {
        const message = (e as Error).message;
        // Une limite atteinte vaut pour tous les appels suivants : inutile de les lancer.
        if (LIMIT.test(message) || FATAL.test(message)) stopped = message;
        if (stopped || attempt >= delays.length) throw e;
        await new Promise((r) => setTimeout(r, delays[attempt]));
      }
    }
  });
  return { ask, saved: () => saved, close: async (complete) => { if (complete) await rm(dir, { recursive: true, force: true }); } };
}
