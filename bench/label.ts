import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import type { Finding } from "../src/audit/types.js";
import { BENCH, Case } from "./cases.js";

/** Transforme l'avis d'une personne sur une alerte en cas de test. */
export function caseFrom(f: Finding, truth: string, o: { id: string; repo: string; ref: string; set?: string; fixed?: string }): Case {
  if (truth !== "vraie" && truth !== "fausse") throw new Error("avis attendu : vraie ou fausse");
  if (!f.file) throw new Error("cette alerte ne vise aucun fichier");
  if (truth === "fausse" && o.fixed) throw new Error("--fixed ne va qu'avec une alerte vraie");
  return Case.parse({
    id: o.id, set: o.set ?? "travail", repo: o.repo, file: f.file, flaw: `${f.title}. ${f.explanation}`.slice(0, 1500),
    checks: [
      { ref: o.ref, expect: truth === "vraie" ? "found" : "silent" },
      ...(o.fixed ? [{ ref: o.fixed, expect: "silent" }] : []),
    ],
  });
}

if (process.argv[1]?.endsWith("label.ts")) {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: {
    id: { type: "string" }, repo: { type: "string" }, ref: { type: "string" }, fixed: { type: "string" }, reserve: { type: "boolean", default: false },
  } });
  const [report, finding, truth] = positionals;
  if (!report || !finding || !truth || !values.id || !values.repo || !values.ref) {
    throw new Error("usage : npm run bench:label -- <findings.json> <IA3> <vraie|fausse> --id <nom> --repo <compte/dépôt> --ref <commit> [--fixed <commit corrigé>] [--reserve]");
  }
  const f = (JSON.parse(readFileSync(report, "utf8")) as { findings: Finding[] }).findings.find((x) => x.id === finding);
  if (!f) throw new Error(`${finding} absent de ${report}`);
  const c = caseFrom(f, truth, { id: values.id, repo: values.repo, ref: values.ref, set: values.reserve ? "reserve" : "travail", ...(values.fixed ? { fixed: values.fixed } : {}) });
  const path = join(BENCH, "cases", `${c.id}.json`);
  if (existsSync(path)) throw new Error(`${path} existe déjà`);
  writeFileSync(path, `${JSON.stringify(c, null, 2)}\n`);
  console.log(`${path}\nRelisez « flaw » : il décrit la faille au juge. L'empreinte du banc change, refaites la mesure de référence.`);
}
