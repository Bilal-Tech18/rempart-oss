import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

export const BENCH = join(fileURLToPath(new URL(".", import.meta.url)));

/** Un cas ne contient jamais de code : seulement où le trouver et ce qu'il faut y voir. */
export const Case = z.strictObject({
  id: z.string().regex(/^[a-z0-9-]+$/),
  /** « reserve » : jamais montré à qui améliore Rempart, sert seulement à valider un changement. */
  set: z.enum(["travail", "reserve"]),
  repo: z.string().regex(/^[\w.-]+\/[\w.-]+$/),
  file: z.string().refine((f) => !f.startsWith("/") && !f.split("/").includes(".."), "chemin relatif attendu"),
  flaw: z.string().min(20),
  /** found : la faille doit être signalée. silent : elle ne doit pas l'être. */
  checks: z.array(z.strictObject({ ref: z.string().regex(/^[0-9a-f]{40}$/), expect: z.enum(["found", "silent"]) })).min(1),
});
export type Case = z.infer<typeof Case>;

export function loadCases(dir = join(BENCH, "cases")): Case[] {
  const cases = readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => {
    const c = Case.parse(JSON.parse(readFileSync(join(dir, f), "utf8")));
    if (`${c.id}.json` !== f) throw new Error(`${f} : le nom du fichier doit être l'id du cas`);
    return c;
  });
  if (!cases.length) throw new Error("aucun cas de test");
  return cases;
}

/** Empreinte des cas et de la notation. Deux mesures ne se comparent que si elle est identique. */
export function digest(): string {
  const hash = createHash("sha256");
  const files = [...["cases.ts", "judge.ts", "run.ts", "score.ts"], ...readdirSync(join(BENCH, "cases")).filter((f) => f.endsWith(".json")).sort().map((f) => `cases/${f}`)];
  for (const f of files) hash.update(`${f}\0`).update(readFileSync(join(BENCH, f))).update("\0");
  return hash.digest("hex").slice(0, 16);
}
