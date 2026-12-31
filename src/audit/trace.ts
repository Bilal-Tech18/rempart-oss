import type { Usage } from "./engines.js";

export interface Span { phase: string; label: string; start: number; end: number; usage?: Usage; tries?: number; cached?: boolean; error?: string }

/** Chronologie d'un audit : une barre par scanner et par appel à l'IA. */
export class Trace {
  readonly spans: Span[] = [];
  phase = "Scanners";
  private readonly origin = performance.now();

  now(): number { return performance.now() - this.origin; }

  async span<T>(label: string, work: (span: Span) => Promise<T>): Promise<T> {
    const span: Span = { phase: this.phase, label, start: this.now(), end: 0 };
    this.spans.push(span);
    try { return await work(span); } catch (e) {
      span.error = (e as Error).message.slice(0, 200);
      throw e;
    } finally { span.end = this.now(); }
  }

  phases(): Array<{ name: string; start: number; end: number; spans: Span[]; usage: Usage }> {
    return [...new Set(this.spans.map((s) => s.phase))].map((name) => {
      const spans = this.spans.filter((s) => s.phase === name);
      const sum = (key: keyof Usage): number => spans.reduce((n, s) => n + (s.usage?.[key] ?? 0), 0);
      return { name, spans, start: Math.min(...spans.map((s) => s.start)), end: Math.max(...spans.map((s) => s.end)), usage: { input: sum("input"), output: sum("output"), cost: sum("cost") } };
    });
  }

  summary(): string {
    return this.phases().map((p) => `${p.name} ${seconds(p.end - p.start)}`).join(", ");
  }
}

const seconds = (ms: number): string => `${ms < 9_950 ? (ms / 1000).toFixed(1).replace(".", ",") : Math.round(ms / 1000)} s`;
const count = (n: number): string => (n >= 1000 ? `${Math.round(n / 1000)} k` : String(n));
const dollars = (n: number): string => `${n.toFixed(2).replace(".", ",")} $`;
const esc = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Page autonome : aucun script, aucune ressource externe. Les noms de fichiers viennent du dépôt audité, donc échappés. */
export function timelinePage(project: string, date: string, trace: Trace): string {
  const phases = trace.phases();
  const total = Math.max(1, ...phases.map((p) => p.end));
  const step = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 1800, 3600].find((s) => total / 1000 / s <= 8) ?? 7200;
  const ticks = Array.from({ length: Math.floor(total / 1000 / step) + 1 }, (_, i) => i * step);
  const at = (ms: number): string => `${((ms / total) * 100).toFixed(3)}%`;
  const row = (s: Span): string => {
    const facts = [seconds(s.end - s.start), ...(s.cached ? ["repris"] : []), ...(s.usage ? [`${count(s.usage.input)} lus`, `${count(s.usage.output)} écrits`] : []), ...(s.tries && s.tries > 1 ? [`${s.tries} essais`] : []), ...(s.error ? ["échec"] : [])].join(" · ");
    return `<div class="row"><span class="name" title="${esc(s.label)}"><bdi>${esc(s.label)}</bdi></span><span class="lane"><i class="${s.error ? "ko" : s.cached ? "memo" : "ok"}" style="left:${at(s.start)};width:${at(s.end - s.start)}" title="${esc(`${s.label} : ${facts}${s.error ? ` (${s.error})` : ""}`)}"></i></span><span class="facts">${esc(facts)}</span></div>`;
  };
  const cost = phases.reduce((n, p) => n + p.usage.cost, 0);
  return `<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Frise de l'audit : ${esc(project)}</title>
<style>
:root{color-scheme:light dark;--fond:light-dark(#fff,#16181d);--texte:light-dark(#1c2230,#e6e8ee);--doux:light-dark(#5b6475,#9aa3b5);--trait:light-dark(#e3e6ec,#2b303a);--ok:light-dark(#2f6fde,#6f9ff2);--memo:light-dark(#9aa7bd,#5d687d);--ko:light-dark(#c93434,#f07070)}
body{margin:0 auto;max-width:1200px;padding:32px 24px;background:var(--fond);color:var(--texte);font:14px/1.5 system-ui,sans-serif}
h1{font-size:22px;margin:0}h2{font-size:15px;margin:28px 0 6px}p{color:var(--doux);margin:4px 0}
.row{display:grid;grid-template-columns:minmax(120px,300px) 1fr 220px;gap:12px;align-items:center;min-height:22px}
.name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;direction:rtl;text-align:left}
.facts{color:var(--doux);font-size:12px;font-variant-numeric:tabular-nums}
.lane{position:relative;height:14px;border-bottom:1px solid var(--trait)}.lane i{position:absolute;top:1px;height:11px;min-width:2px;border-radius:2px}
.ok{background:var(--ok)}.memo{background:var(--memo)}.ko{background:var(--ko)}
.axis .lane{height:18px}.axis b{position:absolute;font-weight:400;font-size:12px;color:var(--doux);border-left:1px solid var(--trait);padding-left:4px}
@media(max-width:700px){.row{grid-template-columns:1fr;gap:0;margin-bottom:8px}}
</style></head><body>
<h1>Frise de l'audit : ${esc(project)}</h1>
<p>${esc(date)} · ${seconds(total)} au total${cost ? ` · équivalent API : ${dollars(cost)} (non facturé avec un abonnement)` : ""}</p>
<div class="row axis"><span></span><span class="lane">${ticks.map((t) => `<b style="left:${at(t * 1000)}">${t} s</b>`).join("")}</span><span></span></div>
${phases.map((p) => `<h2>${esc(p.name)} : ${seconds(p.end - p.start)}${p.usage.input ? `, ${count(p.usage.input)} tokens lus, ${count(p.usage.output)} écrits${p.usage.cost ? `, ${dollars(p.usage.cost)}` : ""}` : ""}</h2>\n${p.spans.map(row).join("\n")}`).join("\n")}
</body></html>
`;
}
