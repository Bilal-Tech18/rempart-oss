import type { Coverage, Finding, Severity } from "./types.js";

const ORDER: Severity[] = ["critical", "high", "medium", "low"];
export const LABEL: Record<Severity, string> = { critical: "Critique", high: "Élevée", medium: "Moyenne", low: "Faible" };
const STATUS = { exploitable: "exploitable", latent: "défaut réel, sans chemin d'exploitation trouvé", refuted: "réfutée", uncertain: "incertaine" };
// Les textes viennent du code audité ou d'un modèle : on neutralise HTML et Markdown.
export const esc = (s: string): string => s.replace(/\s+/g, " ").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/([\\`*_[\]|!#])/g, "\\$1");
export const code = (s: string): string => s.split("\n").map((l) => `    ${l}`).join("\n");
export const sorted = (f: Finding[]): Finding[] => [...f].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
const count = (f: Finding[], s: Severity): number => f.filter((x) => x.severity === s).length;

export function technicalReport(project: string, date: string, findings: Finding[], coverage: Coverage[], scope?: string): string {
  const block = (f: Finding): string => [
    `### ${f.id} · ${LABEL[f.severity]} · ${esc(f.title)}`, "",
    `- Emplacement : ${f.file ? esc(f.file) + (f.line ? `:${f.line}` : "") : "non précisé"}`,
    `- Source : ${esc(f.source)} (${esc(f.rule)})`,
    ...(f.decision ? [`- Décision du ${esc(f.decision.date)} : **${f.decision.status}**. ${esc(f.decision.reason)}`] : []),
    ...(f.changed === undefined ? [] : [`- Touche une ligne modifiée : ${f.changed ? "**oui**" : "non, sans doute plus ancienne"}`]),
    ...(f.also ?? []).map((a) => `- Aussi vue (${a.id}) : ${esc(a.title)}${a.file ? `, ${esc(a.file)}${a.line ? `:${a.line}` : ""}` : ""}`), "", esc(f.explanation), "",
    ...(f.evidence ? ["Preuve :", "", code(f.evidence), ""] : []),
    ...(f.check ? [
      `**Contre-vérification : ${STATUS[f.exploitability!]}.** ${f.check.attacker ? `Qui : ${esc(f.check.attacker)}. ` : ""}${esc(f.check.reason)}`, "",
      ...(f.check.proof ? [`Extrait de ${esc(f.check.file ?? "")} :`, "", code(f.check.proof), ""] : []),
    ] : []),
    `**Correction :** ${esc(f.fix)}`, "",
    ...(f.patch ? [`Patch proposé, à relire et tester : \`${f.patch}\`${f.patchReview?.status === "incomplete" ? `. **Sans doute incomplet :** ${esc(f.patchReview.reason)}` : ""}`, ""] : []),
    ...(f.patchReview?.status === "broken" ? [`Un patch a été écarté, car il casserait le code : ${esc(f.patchReview.reason)}`, ""] : []),
  ].join("\n");
  const section = (title: string, list: Finding[]): string => `## ${title} (${list.length})\n\n${sorted(list).map(block).join("\n") || "Aucune.\n"}`;
  const by = (v: Finding["verdict"]): Finding[] => findings.filter((f) => f.verdict === v && !f.decision);
  // Avec --diff : ce que la modification n'a pas touché passe après, pour ne pas noyer le reste.
  const old = [...by("confirmed"), ...by("needs_review")].filter((f) => f.changed === false);
  const now = (v: Finding["verdict"]): Finding[] => by(v).filter((f) => f.changed !== false);
  return [
    `# Audit de sécurité : ${esc(project)}`, "", `Date : ${date}`, "", ...(scope ? [esc(scope), ""] : []), "## Couverture", "",
    "| Analyse | État | Détail |", "|---|---|---|",
    ...coverage.map((c) => `| ${c.name} | ${{ ok: "Faite", partial: "**Partielle**", skipped: "**Non faite**", failed: "**Échec**" }[c.status]} | ${esc(c.detail)} |`), "",
    section("Failles confirmées", now("confirmed")), section("À vérifier", now("needs_review")),
    ...(old.length ? [section("Sans doute plus anciennes, dans les mêmes fichiers", old)] : []), section("Écartées", by("false_positive")),
    ...(findings.some((f) => f.decision) ? [section("Déjà jugées par une personne", findings.filter((f) => f.decision))] : []),
    "## Limites", "", "Un audit automatisé ne prouve pas l'absence de faille. Les verdicts de l'IA et les patchs doivent être relus par une personne.", "",
  ].join("\n");
}

export function clientReport(project: string, date: string, findings: Finding[], coverage: Coverage[], scope?: string): string {
  const confirmed = findings.filter((f) => f.verdict === "confirmed" && !f.decision);
  const accepted = findings.filter((f) => f.decision?.status === "acceptée");
  const review = findings.filter((f) => f.verdict === "needs_review" && !f.decision);
  const gaps = coverage.filter((c) => c.status !== "ok");
  const urgent = count(confirmed, "critical") + count(confirmed, "high");
  return [
    `# Bilan de sécurité : ${esc(project)}`, "", `Date : ${date}`, "", ...(scope ? [esc(scope), ""] : []),
    urgent ? `**${urgent} point(s) à corriger en priorité.**` : "**Aucune faille grave confirmée par les analyses réalisées.**", "",
    "| Gravité | Confirmées | À vérifier |", "|---|---|---|",
    ...ORDER.map((s) => `| ${LABEL[s]} | ${count(confirmed, s)} | ${count(review, s)} |`), "",
    "## Priorités", "",
    ...(sorted(confirmed).slice(0, 5).map((f, i) => `${i + 1}. **${esc(f.title)}** (${LABEL[f.severity].toLowerCase()}). ${esc(f.fix)}`)),
    ...(confirmed.length ? [] : ["Aucune action urgente identifiée."]), "",
    ...(accepted.length ? ["## Risques acceptés", "", ...sorted(accepted).map((f) => `- **${esc(f.title)}** (${LABEL[f.severity].toLowerCase()}). ${esc(f.decision!.reason)}`), ""] : []),
    ...(gaps.length ? ["## Analyses incomplètes", "", `Ce bilan est partiel. À refaire : ${gaps.map((c) => c.name).join(", ")}.`, ""] : []),
    "Ce bilan réduit le risque, sans garantir l'absence de faille.", "",
  ].join("\n");
}
