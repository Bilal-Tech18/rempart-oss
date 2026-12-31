import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative } from "node:path";
import { scanPasswords } from "./passwords.js";
import { Trace } from "./trace.js";
import { OWN, ownRules } from "./rules.js";
import type { Coverage, Finding, Severity } from "./types.js";

export interface RunResult { code: number; stdout: string; stderr: string; missing: boolean }

export function run(command: string, args: string[], cwd: string, opts: { input?: string; env?: NodeJS.ProcessEnv } = {}): Promise<RunResult> {
  return new Promise((resolve) => {
    const child = execFile(command, args, { cwd, env: opts.env ?? process.env, maxBuffer: 256 * 1024 * 1024, timeout: 10 * 60_000 }, (error, stdout, stderr) => {
      const code = error ? (typeof error.code === "number" ? error.code : -1) : 0;
      resolve({ code, stdout, stderr, missing: (error as NodeJS.ErrnoException | null)?.code === "ENOENT" });
    });
    if (opts.input !== undefined) {
      child.stdin?.on("error", () => {}); // le processus peut se fermer avant d'avoir tout lu : son code de sortie suffit
      child.stdin?.end(opts.input);
    }
  });
}

const severity = (raw: unknown): Severity => {
  const s = String(raw).toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high" || s === "error") return "high";
  if (s === "medium" || s === "moderate" || s === "warning") return "medium";
  return "low";
};
const rel = (root: string, file: string): string => (isAbsolute(file) ? relative(root, file) : file);
type Parsed = Omit<Finding, "id">;

export function parseSemgrep(text: string, root: string): Parsed[] {
  const data = JSON.parse(text) as { results: any[] };
  // Une valeur qui arrive par plusieurs chemins donne plusieurs fois la même alerte.
  const seen = new Set<string>();
  return data.results.filter((r) => { const key = `${r.check_id} ${r.path}:${r.start.line}`; return !seen.has(key) && seen.add(key); }).map((r) => ({
    source: "semgrep", ...nameOf(String(r.check_id), String(r.extra.message ?? "")), severity: severity(r.extra.severity),
    file: rel(root, r.path), line: r.start.line, verdict: "needs_review",
    explanation: r.extra.message, fix: "Voir la recommandation de la règle.",
  }));
}

export function parseGitleaks(text: string, root: string): Parsed[] {
  return ((JSON.parse(text) ?? []) as any[]).map((r) => ({
    source: "gitleaks", rule: r.RuleID, title: `Secret exposé (${r.RuleID})`, severity: "high",
    file: rel(root, r.File), line: r.StartLine, verdict: "needs_review",
    explanation: "Un secret semble présent dans le code. Sa valeur est masquée ici.",
    fix: "Révoquer et remplacer le secret, puis le sortir du code. Le supprimer du fichier ne suffit pas.",
  }));
}

const RANK: Severity[] = ["critical", "high", "medium", "low"];
const parts = (v: string): number[] => v.split("-")[0]!.split(".").map((n) => Number.parseInt(n, 10) || 0);
const compare = (a: string, b: string): number => {
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
};

/** Plus petite version qui corrige toutes les CVE, dans la même majeure si possible. undefined si une CVE n'a pas de correctif. */
export function safeVersion(installed: string, fixes: string[]): string | undefined {
  let target = installed;
  // Changer de majeure peut changer la version requise par les autres CVE : on recalcule jusqu'à stabilité.
  for (let round = 0; round < 20; round++) {
    const before = target;
    for (const fix of fixes) {
      const options = fix.split(",").map((v) => v.trim()).filter(Boolean).sort(compare);
      const [major, minor] = parts(target);
      // Un correctif existe souvent par branche (8.3.7, 8.2.5) : la branche installée décide, pas la plus ancienne.
      const branch = options.find((v) => parts(v)[0] === major && parts(v)[1] === minor);
      const same = options.filter((v) => parts(v)[0] === major);
      const next = branch ?? same.find((v) => compare(v, target) > 0) ?? (target !== installed && same.length ? target : options.find((v) => compare(v, target) > 0) ?? (target !== installed ? target : undefined));
      if (!options.length || !next) return undefined;
      if (compare(next, target) > 0) target = next;
    }
    if (target === before) return target;
  }
  return undefined;
}

/** Une dépendance = une action : ses CVE forment un seul résultat. */
function groupVulnerabilities(list: any[], file: string): Parsed[] {
  const groups = new Map<string, any[]>();
  for (const v of list) {
    const key = `${v.PkgName} ${v.InstalledVersion}`;
    groups.set(key, [...(groups.get(key) ?? []), v]);
  }
  return [...groups].map(([name, all]) => {
    const ids = [...new Set(all.map((v) => String(v.VulnerabilityID)))];
    const installed = String(all[0].InstalledVersion);
    const target = safeVersion(installed, all.map((v) => v.FixedVersion ?? ""));
    const major = target && parts(target)[0] !== parts(installed)[0] ? " Changement de version majeure : à tester." : "";
    return {
      source: "trivy", rule: ids.join(", "), title: `${name} : ${ids.length === 1 ? ids[0] : `${ids.length} vulnérabilités`}`,
      severity: RANK[Math.min(...all.map((v) => RANK.indexOf(severity(v.Severity))))]!, file, verdict: "confirmed",
      explanation: all.map((v) => `${v.VulnerabilityID} (${String(v.Severity).toLowerCase()}) : ${v.Title ?? "sans titre"}`).join(" ; "),
      fix: target ? `Mettre à jour vers ${target} ou plus.${major}` : "Au moins une vulnérabilité n'a pas de correctif publié.",
    };
  });
}

const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|fixtures|mocks?)\/|[.-](?:test|spec|testing)\.\w+$/;
/** Dans un fichier de test, une alerte est le plus souvent une valeur factice : on la garde, en priorité faible. */
/** Semgrep préfixe nos règles par leur dossier d'installation : le nom doit rester le même partout. */
function nameOf(id: string, message: string): { rule: string; title: string } {
  const short = id.split(".").pop()!;
  return OWN.has(short) ? { rule: `rempart.${short}`, title: message.split(". ")[0]!.replace(/\.$/, "") } : { rule: id, title: short };
}

export const demoteTests = (f: Parsed): Parsed => f.file && TEST_FILE.test(f.file) && (f.source === "gitleaks" || f.source === "semgrep")
  ? { ...f, severity: "low", explanation: `${f.explanation} Fichier de test : probablement une valeur factice, à confirmer.` } : f;

export function parseTrivy(text: string): Parsed[] {
  const data = JSON.parse(text) as { Results?: any[] };
  return (data.Results ?? []).flatMap((r) => [
    ...groupVulnerabilities(r.Vulnerabilities ?? [], r.Target),
    ...(r.Misconfigurations ?? []).map((m: any): Parsed => ({
      source: "trivy", rule: m.ID, title: m.Title, severity: severity(m.Severity), file: r.Target,
      line: m.CauseMetadata?.StartLine, verdict: "needs_review", explanation: m.Message ?? "", fix: m.Resolution ?? "",
    })),
  ]);
}

export function parseNpmAudit(text: string): Parsed[] {
  const data = JSON.parse(text) as { vulnerabilities?: Record<string, any>; error?: { summary?: string } };
  if (!data.vulnerabilities) throw new Error(data.error?.summary ?? "réponse npm audit inattendue");
  return Object.values(data.vulnerabilities).map((v) => {
    const advisory = v.via.find((x: unknown) => typeof x === "object");
    return {
      source: "npm-audit", rule: advisory?.url ?? "npm-audit", title: `${v.name} : ${advisory?.title ?? "dépendance transitive vulnérable"}`,
      severity: severity(v.severity), file: "package-lock.json", verdict: "confirmed",
      explanation: `Versions touchées : ${v.range}.`,
      fix: v.fixAvailable ? "Correctif disponible : vérifier avec `npm audit fix --dry-run`." : "Aucun correctif automatique.",
    };
  });
}

type Scan = { findings: Parsed[]; coverage: Coverage };

export async function scan(root: string, trace = new Trace()): Promise<{ findings: Finding[]; coverage: Coverage[] }> {
  const temp = await mkdtemp(join(tmpdir(), "rempart-"));
  const tool = async (name: string, args: string[], ok: number[], parse: (r: RunResult) => Promise<Parsed[]> | Parsed[]): Promise<Scan> => {
    const command = name === "npm-audit" ? "npm" : name;
    const r = await trace.span(name, () => run(command, args, root));
    if (r.missing) return { findings: [], coverage: { name, status: "skipped", detail: "outil non installé" } };
    try {
      if (!ok.includes(r.code)) throw new Error(r.stderr.trim().slice(0, 300) || `code ${r.code}`);
      const findings = await parse(r);
      return { findings, coverage: { name, status: "ok", detail: `${findings.length} résultat(s)` } };
    } catch (e) {
      return { findings: [], coverage: { name, status: "failed", detail: (e as Error).message.replace(/\s+/g, " ") } };
    }
  };
  try {
    const leaks = join(temp, "gitleaks.json");
    const jobs: Promise<Scan>[] = [
      scanPasswords(root),
      tool("semgrep", ["scan", "--config", "p/default", "--config", ownRules(), "--metrics=off", "--json", "--quiet", "."], [0, 1], (r) => parseSemgrep(r.stdout, root)),
      tool("gitleaks", ["dir", ".", "--redact", "--no-banner", "--exit-code", "0", "--report-format", "json", "--report-path", leaks], [0],
        async () => parseGitleaks(await readFile(leaks, "utf8"), root)),
      tool("trivy", ["fs", "--quiet", "--format", "json", "--scanners", "vuln,misconfig", "."], [0], (r) => parseTrivy(r.stdout)),
    ];
    if (existsSync(join(root, "package-lock.json"))) {
      jobs.push(tool("npm-audit", ["audit", "--json"], [0, 1], (r) => parseNpmAudit(r.stdout)));
    }
    const results = await Promise.all(jobs);
    // npm audit double Trivy sur les dépendances : on ne le garde que si Trivy n'a pas tourné.
    const npm = results.find((r) => r.coverage.name === "npm-audit");
    if (npm && results.some((r) => r.coverage.name === "trivy" && r.coverage.status === "ok")) {
      npm.coverage.detail += npm.findings.length ? ", déjà couvert(s) par trivy" : "";
      npm.findings = [];
    }
    // Une ligne déjà signalée par gitleaks n'a pas besoin d'une seconde alerte.
    const known = new Set(results.flatMap((r) => r.findings).filter((f) => f.source === "gitleaks").map((f) => `${f.file}:${f.line}`));
    const all = results.flatMap((r) => r.findings).filter((f) => f.source !== "rempart" || !known.has(`${f.file}:${f.line}`));
    return {
      findings: all.map(demoteTests).map((f, i) => ({ id: `R${i + 1}`, ...f })),
      coverage: results.map((r) => r.coverage),
    };
  } finally { await rm(temp, { recursive: true, force: true }); }
}

/** Alertes Semgrep sur quelques fichiers seulement, avec les règles d'un audit complet. */
export async function semgrepOn(root: string, files: string[]): Promise<Finding[]> {
  const r = await run("semgrep", ["scan", "--config", "p/default", "--config", ownRules(), "--metrics=off", "--json", "--quiet", "--", ...files], root);
  if (r.missing || (r.code !== 0 && r.code !== 1)) throw new Error("semgrep n'a pas pu tourner");
  return parseSemgrep(r.stdout, root).map((f, i) => ({ ...f, id: `R${i + 1}` }));
}

/** Secrets d'un dossier, à masquer avant d'envoyer son code. Échoue si gitleaks n'a pas pu tourner. */
export async function secretsOf(root: string): Promise<Finding[]> {
  const temp = await mkdtemp(join(tmpdir(), "rempart-"));
  try {
    const report = join(temp, "gitleaks.json");
    const r = await run("gitleaks", ["dir", ".", "--redact", "--no-banner", "--exit-code", "0", "--report-format", "json", "--report-path", report], root);
    if (r.missing || r.code !== 0) throw new Error("gitleaks n'a pas pu tourner : aucun code n'est envoyé");
    return [...parseGitleaks(await readFile(report, "utf8"), root), ...(await scanPasswords(root)).findings].map((f, i) => ({ ...f, id: `S${i + 1}` }));
  } finally { await rm(temp, { recursive: true, force: true }); }
}
