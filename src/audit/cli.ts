#!/usr/bin/env node
import { mkdir, rm, stat, writeFile } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { JOBS, loadSources, review } from "./ai.js";
import { applyDecisions, decideFromReport, loadDecisions } from "./decisions.js";
import { changesSince, onlyChanged, patchesOf, shorten, toReview } from "./diff.js";
import { findBreaches } from "./policy.js";
import { reviewPatches } from "./patch-review.js";
import { linkedNames, type Linked } from "./linked.js";
import { idleThrottles, layoutOnlyPages, unvalidatedBodies, unvalidatedWrites } from "./rules.js";
import { compareRights } from "./rights.js";
import { openSession, resumeDir } from "./session.js";
import { timelinePage, Trace } from "./trace.js";
import { askFor, ENGINES, NOTICE, reviewerWith, type Engine } from "./engines.js";
import { writePatches } from "./patch.js";
import { prSummary, sarif } from "./github.js";
import { clientReport, technicalReport } from "./report.js";
import { scan, secretsOf } from "./scanners.js";
import { chooseFiles } from "./choose.js";
import { MAX_FILES, TWICE } from "./select.js";
import { dropRootTwins, mergeDuplicates } from "./merge.js";
import { verify } from "./verify.js";

const HELP = `Usage : rempart <dossier> [options]
        rempart decide <dossier> <alerte> <fausse|acceptee> --raison "..."   Ne plus remonter cette alerte tant que son code ne change pas

  --ai <moteur>    Tri et revue par IA. ENVOIE des fichiers de code au fournisseur choisi.
                     claude  abonnement Claude, via Claude Code
                     codex   abonnement ChatGPT, via Codex
                     api     API Anthropic, facturée
  --diff <base>    Seulement les fichiers modifiés depuis cette branche ou ce commit, par exemple --diff main
  --with <dossier> Projet lié (celui qui appelle cette API, par exemple), pour trancher les failles qui en dépendent.
                     Répétable. Son code est aussi envoyé à l'IA, mais il n'est pas audité.
  --max-files <n>  Nombre maximal de fichiers relus par l'IA (défaut : ${MAX_FILES})
  --jobs <n>       Appels à l'IA en même temps, de 1 à 8 (défaut : ${JOBS})
  --no-rights      Sans la comparaison des droits entre routes (1 à 6 appels à l'IA)
  --policy         Déduit qui a le droit de faire quoi, puis cherche les contournements.
                     Un appel de plus par fichier relu : à garder pour un audit approfondi
  --no-verify      Sans la contre-vérification des failles trouvées par l'IA (plus rapide, plus de bruit)
  --double         Relit deux fois les ${TWICE} fichiers les plus sensibles : plus régulier, mais bien plus d'alertes
  --out <dossier>  Dossier du rapport (défaut : <dossier>/rempart-report)
  --strict         Code de sortie 3 si une analyse manque ou échoue

Codes de sortie : 0 rien de grave, 1 faille critique ou élevée confirmée (avec --diff : sur une ligne modifiée), 2 erreur d'usage, 3 couverture incomplète.`;

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      ai: { type: "string" }, diff: { type: "string" }, raison: { type: "string" }, with: { type: "string", multiple: true, default: [] }, jobs: { type: "string", default: String(JOBS) }, "no-rights": { type: "boolean", default: false }, policy: { type: "boolean", default: false }, "no-verify": { type: "boolean", default: false }, double: { type: "boolean", default: false }, strict: { type: "boolean", default: false }, help: { type: "boolean", short: "h", default: false },
      "max-files": { type: "string", default: String(MAX_FILES) }, out: { type: "string" },
    },
  });
  if (values.help) { console.log(HELP); return 0; }
  if (positionals[0] === "decide" && positionals.length === 4) {
    const [, dir, id, status] = positionals as [string, string, string, string];
    const title = await decideFromReport(resolve(dir), resolve(values.out ?? join(dir, "rempart-report")), id, status, values.raison ?? "");
    console.log(`Décision enregistrée dans ${dir}/.rempart/decisions.json, à commiter avec le code : ${title}`);
    return 0;
  }
  const maxFiles = Number(values["max-files"]);
  if (positionals.length !== 1 || !Number.isInteger(maxFiles) || maxFiles < 1) { console.error(HELP); return 2; }
  const jobs = Number(values.jobs);
  if (!Number.isInteger(jobs) || jobs < 1 || jobs > 8) { console.error("--jobs : de 1 à 8."); return 2; }
  const engine = values.ai as Engine | undefined;
  if (engine !== undefined && !ENGINES.includes(engine)) { console.error(`Moteur IA inconnu : ${engine}. Choix : ${ENGINES.join(", ")}.`); return 2; }
  const root = resolve(positionals[0]!);
  if (!(await stat(root).catch(() => undefined))?.isDirectory()) { console.error(`Dossier introuvable : ${root}`); return 2; }
  const dirs = values.with.map((d) => resolve(d)), names = linkedNames(dirs);
  if (dirs.length && (!engine || values["no-verify"])) { console.error("--with sert à la contre-vérification : il faut --ai, sans --no-verify."); return 2; }
  const linked: Linked[] = [];
  for (const [i, dir] of dirs.entries()) {
    // Avant les scanners : un secret du projet lié doit être masqué lui aussi, et un dossier faux doit échouer tout de suite.
    if (dir === root || !(await stat(dir).catch(() => undefined))?.isDirectory()) { console.error(`Projet lié introuvable ou identique au projet audité : ${dir}`); return 2; }
    const code = await loadSources(dir, await secretsOf(dir));
    if (!code) { console.error(`Le projet lié doit être un dépôt Git : ${dir}`); return 2; }
    linked.push({ name: names[i]!, sources: code.sources });
  }
  const out = resolve(values.out ?? join(root, "rempart-report"));

  // Avant les scanners : une base introuvable doit échouer tout de suite.
  const changes = values.diff === undefined ? undefined : await changesSince(root, values.diff);
  const decisions = await loadDecisions(root, changes?.commit);
  let patches = new Map<string, string>(), scope: string | undefined;

  console.log(`Analyse de ${root}${changes ? `, ${changes.files.size} fichier(s) modifié(s) depuis ${values.diff}` : ""}`);
  const trace = new Trace();
  let { findings, coverage } = await scan(root, trace);
  findings = dropRootTwins(findings);
  const loaded = await loadSources(root, findings);
  if (loaded) findings.push(...[...idleThrottles(loaded.sources), ...layoutOnlyPages(loaded.sources), ...unvalidatedBodies(loaded.sources), ...unvalidatedWrites(loaded.sources)].map((f, i) => ({ id: `T${i + 1}`, ...f })));
  const gitleaks = coverage.find((c) => c.name === "gitleaks")?.status === "ok";
  let only: string[] | undefined;
  if (changes) {
    if (!loaded) throw new Error("--diff : le dossier doit être un dépôt Git.");
    const { files, skipped } = toReview(changes, loaded.sources, findings);
    only = files;
    if (gitleaks) patches = await patchesOf(root, changes, files, loaded.sources);
    if (skipped.length) console.log(`  Interface sans indice de risque, non relue : ${skipped.join(", ")}`);
    if (changes.removed.length) console.log(`  Fichier(s) supprimé(s), à contrôler vous-même : ${changes.removed.join(", ")}`);
    scope = `Audit limité aux ${changes.files.size} fichier(s) modifié(s) depuis ${values.diff} (${changes.commit.slice(0, 8)}). Le reste du projet n'a pas été relu.${changes.removed.length ? ` Fichier(s) supprimé(s), à contrôler à la main : ${changes.removed.join(", ")}.` : ""}`;
  }
  if (engine) {
    console.log(`Revue IA : ${NOTICE[engine]} ${maxFiles} fichiers au maximum.${linked.length ? ` Des extraits de ${names.join(", ")} sont envoyés aussi.` : ""} Les lignes où un secret ou un mot de passe est repéré sont masquées.`);
    if (!gitleaks) {
      console.error("Revue IA annulée : sans gitleaks, un secret du code pourrait être envoyé. Installez gitleaks.");
      coverage.push({ name: "ia", status: "skipped", detail: "gitleaks indisponible, secrets non masquables" });
    } else {
      const session = await openSession(askFor(engine), engine, resumeDir(root), trace);
      const { ask } = session;
      trace.phase = "Relecture par l'IA";
      const result = await review(root, findings, reviewerWith(ask), maxFiles, console.log, only, values.double, new Map([...patches].map(([f, p]) => [f, shorten(p)])), jobs, (s, r, m, strong) => chooseFiles(s, r, m, ask, strong));
      // Les alertes des autres fichiers ont servi à masquer les secrets : elles sortent du rapport ici.
      findings = result.findings;
      coverage.push(result.coverage);
      if (values["no-rights"]) coverage.push({ name: "comparaison des droits", status: "skipped", detail: "option --no-rights" });
      else {
        trace.phase = "Comparaison des droits";
        const compared = await compareRights(result.sources, findings, ask);
        findings = compared.findings;
        coverage.push(compared.coverage);
      }
      if (values.policy) {
        trace.phase = "Politique d'accès";
        const breached = await findBreaches(result.sources, result.files, findings, ask, jobs);
        findings = breached.findings;
        coverage.push(breached.coverage);
      }
      if (changes) findings = onlyChanged(findings, changes, patches);
      if (values["no-verify"]) coverage.push({ name: "contre-vérification", status: "skipped", detail: "option --no-verify" });
      else {
        trace.phase = "Contre-vérification";
        const checked = await verify(result.sources, findings, ask, console.log, jobs, linked);
        findings = checked.findings;
        coverage.push(checked.coverage);
      }
      trace.phase = "Doublons";
      const merged = await mergeDuplicates(findings, ask);
      findings = merged.findings;
      coverage.push(merged.coverage);
      if (decisions.length) {
        trace.phase = "Décisions";
        const judged = await applyDecisions(root, findings, decisions, ask);
        findings = judged.findings;
        coverage.push(judged.coverage);
      }
      if (!values["no-verify"]) {
        trace.phase = "Relecture des patchs";
        const reread = await reviewPatches(result.sources, findings, ask, jobs);
        findings = reread.findings;
        coverage.push(reread.coverage);
      }
      const complete = !coverage.some((c) => c.status === "failed" && !["semgrep", "trivy", "npm-audit"].includes(c.name));
      await session.close(complete);
      if (!complete) console.error(`Revue IA incomplète. ${session.saved()} réponse(s) gardée(s) 7 jours : relancez la même commande pour reprendre.`);
    }
  } else {
    if (decisions.length) {
      const judged = await applyDecisions(root, findings, decisions);
      findings = judged.findings;
      coverage.push(judged.coverage);
    }
    coverage.push({ name: "ia", status: "skipped", detail: "option --ai non demandée" });
  }

  await mkdir(out, { recursive: true });
  await rm(join(out, "patches"), { recursive: true, force: true });
  if (changes) findings = onlyChanged(findings, changes, patches);
  const proposed = await writePatches(root, out, findings.filter((f) => !f.decision));
  const date = new Date().toISOString().slice(0, 10);
  const project = basename(root);
  await writeFile(join(out, "rapport-technique.md"), technicalReport(project, date, findings, coverage, scope));
  await writeFile(join(out, "rapport-client.md"), clientReport(project, date, findings, coverage, scope));
  await writeFile(join(out, "findings.json"), JSON.stringify({ project, date, ...(scope ? { scope } : {}), coverage, findings }, null, 2));

  await writeFile(join(out, "rempart.sarif"), JSON.stringify(sarif(findings), null, 2));
  await writeFile(join(out, "resume-pr.md"), prSummary(findings, coverage, scope));
  await writeFile(join(out, "frise.html"), timelinePage(project, date, trace));

  for (const c of coverage) console.log(`  ${c.status === "ok" ? "✓" : "✗"} ${c.name} : ${c.detail}`);
  console.log(`${findings.length} résultat(s), ${proposed} patch(s) proposé(s). Rapport : ${out}`);
  console.log(`Durée : ${trace.summary()}. Détail dans frise.html.`);
  if (findings.some((f) => f.verdict === "confirmed" && !f.decision && f.changed !== false && (f.severity === "critical" || f.severity === "high"))) return 1;
  return values.strict && coverage.some((c) => c.status !== "ok") ? 3 : 0;
}

main().then((code) => { process.exitCode = code; }, (e: Error) => { console.error(e.message); process.exitCode = 2; });
