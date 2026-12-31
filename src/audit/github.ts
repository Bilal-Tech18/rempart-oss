import { LABEL, code, esc, sorted } from "./report.js";
import type { Coverage, Finding, Severity } from "./types.js";

const open = (findings: Finding[]): Finding[] => findings.filter((f) => f.verdict !== "false_positive" && !f.decision);
const SCORE: Record<Severity, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "2.0" };

/** Format lu par GitHub code scanning et par la plupart des éditeurs. */
export function sarif(findings: Finding[]): object {
  const list = open(findings).filter((f) => f.file);
  const rules = [...new Set(list.map((f) => f.rule))];
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Rempart", rules: rules.map((id) => ({ id, shortDescription: { text: id }, properties: { tags: ["security"] } })) } },
      results: sorted(list).map((f) => ({
        ruleId: f.rule, ruleIndex: rules.indexOf(f.rule),
        level: f.verdict !== "confirmed" ? "note" : f.severity === "critical" || f.severity === "high" ? "error" : "warning",
        message: { text: `${f.title}\n\n${f.explanation}\n\nCorrection : ${f.fix}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: encodeURI(f.file!), uriBaseId: "%SRCROOT%" }, region: { startLine: Math.max(1, f.line ?? 1) } } }],
        properties: { "security-severity": SCORE[f.severity], verdict: f.verdict, source: f.source },
      })),
    }],
  };
}

const MAX_COMMENT = 60_000;

/** Commentaire de pull request : d'abord ce que la modification a introduit. */
export function prSummary(findings: Finding[], coverage: Coverage[], scope?: string): string {
  const all = sorted(open(findings));
  const list = [...all.filter((f) => f.verdict === "confirmed"), ...all.filter((f) => f.verdict !== "confirmed")];
  const recent = list.filter((f) => f.changed !== false), older = list.filter((f) => f.changed === false);
  const line = (f: Finding): string => `- **${LABEL[f.severity]}**${f.verdict === "confirmed" ? "" : " (à vérifier)"} : ${esc(f.title)}${f.file ? ` (${esc(f.file)}${f.line ? `:${f.line}` : ""})` : ""}`;
  const detail = (f: Finding): string => [line(f), "", "<details><summary>Détail</summary>", "", esc(f.explanation), "", ...(f.evidence ? [code(f.evidence), ""] : []), `Correction : ${esc(f.fix)}`, "", "</details>", ""].join("\n");
  const gaps = coverage.filter((c) => c.status !== "ok");
  const blocks = recent.map(detail);
  const head = ["<!-- rempart -->", "## Audit de sécurité Rempart", "", ...(scope ? [esc(scope), ""] : []), recent.length ? `${recent.length} point(s) à regarder.` : "Rien à signaler sur cette modification.", ""];
  const tail = [
    ...(older.length ? ["<details><summary>Sans doute plus ancien, dans les mêmes fichiers (" + older.length + ")</summary>", "", ...older.map(line), "", "</details>", ""] : []),
    ...(gaps.length ? [`**Audit incomplet :** ${gaps.map((c) => esc(c.name)).join(", ")}.`, ""] : []),
    "Un audit automatisé ne prouve pas l'absence de faille.", "",
  ];
  let size = [...head, ...tail].join("\n").length, shown = 0;
  while (shown < blocks.length && size + blocks[shown]!.length < MAX_COMMENT) size += blocks[shown++]!.length + 1;
  return [...head, ...blocks.slice(0, shown), ...(shown < blocks.length ? [`${blocks.length - shown} autre(s) point(s) dans le rapport technique.`, ""] : []), ...tail].join("\n")
    .replace(/@(?=\w)/g, "@\u200b"); // « @Throttle » notifierait le compte GitHub de ce nom
}
