import type { Stage } from "./judge.js";

export interface CheckResult {
  id: string; set: "travail" | "reserve"; ref: string; expect: "found" | "silent";
  /** Un résultat par répétition. Absent si la mesure a échoué. */
  stages: Stage[];
  errors: number;
  /** Le fichier serait-il relu dans un vrai audit ? Un fichier non choisi est une faille manquée. */
  selected: boolean;
}
export interface Report { at: string; digest: string; model: string; engine: string; repeat: number; checks: CheckResult[] }

const key = (c: CheckResult): string => `${c.id}@${c.ref.slice(0, 8)}`;
export const passed = (c: Pick<CheckResult, "expect">, s: Stage): boolean => (c.expect === "found") === (s === "trouvée");
const rate = (c: CheckResult): number => c.stages.filter((s) => passed(c, s)).length / c.stages.length;

export function summary(checks: CheckResult[]): string {
  const line = (set: string, own: CheckResult[]): string => {
    const part = (expect: string): string => {
      const c = own.filter((x) => x.expect === expect && x.stages.length);
      return `${c.reduce((n, x) => n + rate(x), 0).toFixed(1).replace(".0", "")}/${c.length}`;
    };
    const real = own.filter((c) => c.expect === "found");
    const caught = real.filter((c) => c.selected && c.stages.length).reduce((n, c) => n + rate(c), 0);
    return `${set.padEnd(8)} failles trouvées ${part("found")} ; silence après correction ${part("silent")} ; fichiers choisis ${real.filter((c) => c.selected).length}/${real.length} ; en audit réel ${caught.toFixed(1).replace(".0", "")}/${real.length} ; ${own.reduce((n, c) => n + c.errors, 0)} échec(s)`;
  };
  return (["travail", "reserve"] as const).map((s) => line(s, checks.filter((c) => c.set === s))).join("\n");
}

/** Faut-il garder le changement ? Seul un basculement de majorité compte : le reste est du hasard. */
export function compare(before: Report, after: Report): { decision: "accepter" | "refuser" | "indécis" | "invalide"; why: string[] } {
  const invalid = (why: string): { decision: "invalide"; why: string[] } => ({ decision: "invalide", why: [why] });
  if (before.digest !== after.digest) return invalid("les cas ou la notation ont changé entre les deux mesures");
  if (before.model !== after.model || before.engine !== after.engine) return invalid("le modèle ou le moteur a changé");
  if (before.repeat < 3 || after.repeat < 3) return invalid("au moins 3 répétitions sont nécessaires");
  const olds = new Map(before.checks.map((c) => [key(c), c]));
  if (olds.size !== after.checks.length || after.checks.some((c) => !olds.has(key(c)))) return invalid("les deux mesures n'ont pas les mêmes contrôles");
  if ([...before.checks, ...after.checks].some((c) => c.errors || !c.stages.length)) return invalid("des mesures ont échoué, à relancer");

  const net = { travail: 0, reserve: 0 };
  const why: string[] = [];
  let lost = 0;
  for (const c of after.checks) {
    const old = olds.get(key(c))!;
    // Une faille ne compte que si un vrai audit lirait son fichier.
    const good = (x: CheckResult): boolean => rate(x) > 0.5 && (x.expect === "silent" || x.selected);
    const was = good(old), is = good(c);
    if (was && !is) {
      net[c.set]--;
      if (c.expect === "found") lost++;
      why.push(`${c.set === "reserve" ? "un cas de réserve" : key(c)} : ${c.expect === "found" ? "faille perdue" : "fausse alerte revenue"}`);
    } else if (!was && is) {
      net[c.set]++;
      why.push(`${c.set === "reserve" ? "un cas de réserve" : key(c)} : ${c.expect === "found" ? "faille gagnée" : "fausse alerte évitée"}`);
    }
  }
  why.push(`bilan : travail ${net.travail}, réserve ${net.reserve}`);
  if (lost || net.reserve < 0 || net.travail < 0) return { decision: "refuser", why };
  return { decision: net.travail + net.reserve >= 2 ? "accepter" : "indécis", why };
}
