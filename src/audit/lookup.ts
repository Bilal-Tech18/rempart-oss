export interface Excerpt { file: string; line: number; source: string }

const MAX_TOTAL = 30_000, PER_REQUEST = 9_000;
/** Au-delà, c'est du code minifié ou un piège pour ralentir la recherche. */
const MAX_LINE = 2_000;
const DEFINITION = (n: string): RegExp => new RegExp(
  `(?:function(?:\\s*\\*\\s*|\\s+)|(?:class|interface|type|enum|const|let|var|def|model)\\s+)${n}\\b|^\\s*(?:(?:public|private|protected|static|async|export|readonly)\\s+)*${n}\\s*(?:\\([^;]*\\{\\s*$|\\(\\s*$|:\\s*(?:async\\s*)?\\()`);

/** Cherche dans le dépôt le code demandé par l'IA : elle n'a aucun outil, c'est Rempart qui lit. */
export class Lookup {
  constructor(private readonly sources: Map<string, string>) {}

  /** « symbole », « objet.méthode » ou « chemin/de/fichier.ts ». Définitions d'abord, puis usages. */
  find(requests: string[], seen: Set<string> = new Set(), definitionsOnly = false, limit = MAX_TOTAL, within?: Set<string>): Excerpt[] {
    const out: Excerpt[] = [];
    let left = limit;
    for (const raw of [...new Set(requests.map((r) => r.trim()))].filter(Boolean).slice(0, definitionsOnly ? 60 : 10)) {
      let budget = Math.min(PER_REQUEST, left);
      for (const e of this.candidates(raw, definitionsOnly, within)) {
        const key = `${e.file}:${e.line}`;
        if (seen.has(key) || e.source.length > budget) continue;
        seen.add(key);
        out.push(e);
        budget -= e.source.length; left -= e.source.length;
      }
    }
    return out;
  }

  private *candidates(raw: string, definitionsOnly: boolean, within?: Set<string>): Generator<Excerpt> {
    const files = [...this.sources.keys()].filter((f) => f === raw || f.endsWith(`/${raw.replace(/^[@~.]*\/+/, "")}`));
    if (/[/.]/.test(raw) && files.length) {
      for (const f of files.slice(0, 2)) yield { file: f, line: 1, source: this.sources.get(f)!.slice(0, PER_REQUEST - 200) };
      return;
    }
    const name = raw.replace(/\(.*$/, "").split(/[.#]/).pop()!;
    if (!/^[A-Za-z_$][\w$]{2,}$/.test(name)) return;
    const word = name.replace(/\$/g, "\\$");
    const definition = DEFINITION(word), usage = new RegExp(`(?<![\\w$])${word}(?![\\w$])`);
    const defs: Excerpt[] = [], uses: Excerpt[] = [];
    for (const [file, source] of this.sources) {
      if (within && !within.has(file)) continue;
      if (!source.includes(name)) continue;
      const lines = source.split("\n");
      let covered = -1;
      lines.forEach((text, i) => {
        if (text.length > MAX_LINE || !usage.test(text)) return;
        if (definition.test(text)) {
          defs.push(window(file, lines, i - 6, i + 55));
          covered = i + 55;
        } else if (i > covered && !/^\s*(?:import\b|\/\/|\*)/.test(text)) {
          uses.push(window(file, lines, i - 14, i + 10));
          covered = i + 10;
        }
      });
    }
    yield* defs.slice(0, 5);
    if (!definitionsOnly) yield* uses.slice(0, 12);
  }
}

function window(file: string, lines: string[], from: number, to: number): Excerpt {
  const start = Math.max(0, from);
  return { file, line: start + 1, source: lines.slice(start, to + 1).join("\n") };
}
