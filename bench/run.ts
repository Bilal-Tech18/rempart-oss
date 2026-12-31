import { existsSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { loadSources, review } from "../src/audit/ai.js";
import { isSecret } from "../src/audit/passwords.js";
import { askFor, ENGINES, MODEL, NOTICE, reviewerWith, type Ask, type Engine } from "../src/audit/engines.js";
import { run, secretsOf, semgrepOn } from "../src/audit/scanners.js";
import { chooseFiles } from "../src/audit/choose.js";
import { MAX_FILES, rank } from "../src/audit/select.js";
import type { Finding } from "../src/audit/types.js";
import { verify } from "../src/audit/verify.js";
import { BENCH, digest, loadCases } from "./cases.js";
import { judge, type Stage } from "./judge.js";
import { summary, type CheckResult, type Report } from "./score.js";

const { values } = parseArgs({ options: {
  ai: { type: "string", default: "claude" }, repeat: { type: "string", default: "1" }, only: { type: "string" },
  jobs: { type: "string", default: "5" }, out: { type: "string" }, "dry-run": { type: "boolean", default: false },
} });
const engine = values.ai as Engine;
const repeat = Number(values.repeat), jobs = Number(values.jobs);
if (!(ENGINES as readonly string[]).includes(engine)) throw new Error(`--ai : ${ENGINES.join(", ")}`);
if (!Number.isInteger(repeat) || repeat < 1 || repeat > 10 || !Number.isInteger(jobs) || jobs < 1 || jobs > 8) throw new Error("--repeat de 1 à 10, --jobs de 1 à 8");
const cases = loadCases().filter((c) => !values.only || c.id.includes(values.only));
if (!cases.length) throw new Error("aucun cas ne correspond");

const cache = join(BENCH, ".cache");
await mkdir(cache, { recursive: true });
const must = async (cmd: string, args: string[], cwd: string): Promise<void> => {
  const r = await run(cmd, args, cwd);
  if (r.missing || r.code !== 0) throw new Error(`${cmd} ${args[0]} : ${r.stderr.trim().slice(-200)}`);
};

const dry = values["dry-run"];
/** Une copie du dépôt par version, avec ses secrets repérés avant tout envoi. */
async function checkout(repo: string, ref: string, files: string[]): Promise<{ root: string; alerts: Finding[]; ranked: string[] }> {
  const root = join(cache, `${repo.replace("/", "__")}@${ref.slice(0, 12)}`);
  if (!existsSync(root)) await must("git", ["worktree", "add", "--detach", root, ref], join(cache, repo.replace("/", "__")));
  const alerts = (await Promise.all([secretsOf(root), semgrepOn(root, files)])).flat();
  const loaded = await loadSources(root, alerts);
  if (!loaded) throw new Error(`${root} illisible`);
  const order = rank(loaded.sources, alerts), ranked = order.map((r) => r.file);
  // Comme en audit réel : sur un gros projet, l'IA complète le classement.
  return { root, alerts, ranked: dry ? ranked : (await chooseFiles(loaded.sources, ranked, MAX_FILES, askFor(engine), order.filter((r) => !r.weak).length)).files };
}

const trees = new Map<string, Awaited<ReturnType<typeof checkout>>>();
for (const repo of new Set(cases.map((c) => c.repo))) {
  const dir = join(cache, repo.replace("/", "__"));
  if (!existsSync(dir)) await must("gh", ["repo", "clone", repo, dir, "--", "-q", "--no-checkout"], cache);
  const files = new Map<string, Set<string>>();
  for (const c of cases) if (c.repo === repo) for (const k of c.checks) files.set(k.ref, (files.get(k.ref) ?? new Set()).add(c.file));
  for (const [ref, own] of files) {
    if ((await run("git", ["cat-file", "-e", `${ref}^{commit}`], dir)).code !== 0) await must("git", ["fetch", "-q", "origin", ref], dir);
    trees.set(`${repo}@${ref}`, await checkout(repo, ref, [...own]));
  }
}
for (const c of cases) for (const k of c.checks) if (!existsSync(join(trees.get(`${c.repo}@${k.ref}`)!.root, c.file))) throw new Error(`${c.id} : ${c.file} absent de ${k.ref.slice(0, 8)}`);

const checks: CheckResult[] = cases.flatMap((c) => c.checks.map((k) => {
  const rank = trees.get(`${c.repo}@${k.ref}`)!.ranked.indexOf(c.file);
  return { id: c.id, set: c.set, ref: k.ref, expect: k.expect, stages: [], errors: 0, selected: rank >= 0 && rank < MAX_FILES };
}));
if (values["dry-run"]) {
  for (const c of checks) if (c.expect === "found") console.log(`${c.selected ? "lu    " : "NON LU"} ${c.set.padEnd(8)} ${c.id}`);
  console.log(`${checks.length} contrôle(s), empreinte ${digest()}. Aucun appel à l'IA.`);
  process.exit(0);
}
console.log(NOTICE[engine]);

const base = askFor(engine);
let calls = 0;
const ask: Ask = (s, p, z) => { calls++; return base(s, p, z); };
const details: unknown[] = [];

async function measure(check: CheckResult, round: number): Promise<void> {
  const c = cases.find((x) => x.id === check.id)!;
  const { root, alerts } = trees.get(`${c.repo}@${check.ref}`)!;
  try {
    const first = await review(root, alerts.filter((f) => f.file === c.file || isSecret(f)), reviewerWith(ask), 1, undefined, [c.file]);
    if (first.coverage.status !== "ok") throw new Error(`relecture : ${first.coverage.detail}`);
    const second = await verify(first.sources, first.findings, ask);
    if (second.coverage.status !== "ok") throw new Error(`contre-vérification : ${second.coverage.detail}`);
    const own = second.findings.filter((f) => !isSecret(f));
    const { stage, match } = await judge(c.flaw, own, ask);
    check.stages.push(stage);
    details.push({ id: check.id, set: check.set, ref: check.ref, expect: check.expect, round, stage, match, findings: own });
    if (check.set === "travail") console.log(`${(check.expect === "found") === (stage === "trouvée") ? "✓" : "✗"} ${check.id} ${check.expect === "found" ? "avant" : "après"} correction : ${stage}${match ? ` (${match.severity}, ${match.exploitability ?? match.verdict})` : ""}`);
  } catch (e) {
    check.errors++;
    console.log(`! ${check.id} : ${(e as Error).message.slice(0, 200)}`);
  }
}

const queue = Array.from({ length: repeat }, (_, round) => checks.map((c) => ({ c, round }))).flat();
const started = Date.now();
let next = 0;
await Promise.all(Array.from({ length: jobs }, async () => {
  for (let q = queue[next++]; q; q = queue[next++]) await measure(q.c, q.round);
}));

const report: Report = { at: new Date().toISOString(), digest: digest(), model: MODEL, engine, repeat, checks };
const out = values.out ?? join(BENCH, "results", report.at.replace(/[:.]/g, "-"));
await mkdir(out, { recursive: true });
await writeFile(join(out, "report.json"), JSON.stringify(report, null, 1));
// Les textes citent du code privé : dossier ignoré par git. La réserve est à part, à ne pas donner à qui propose un changement.
for (const set of ["travail", "reserve"]) await writeFile(join(out, `details-${set}.json`), JSON.stringify(details.filter((d) => (d as { set: string }).set === set), null, 1));
console.log(`\n${summary(checks)}\n${calls} appels, ${Math.round((Date.now() - started) / 1000)} s, empreinte ${report.digest}\n${out}`);
