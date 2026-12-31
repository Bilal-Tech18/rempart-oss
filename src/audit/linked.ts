import { basename } from "node:path";
import { ContextIndex } from "./context.js";
import { Lookup, type Excerpt } from "./lookup.js";
import type { Finding } from "./types.js";
import { neighbours } from "./verify.js";

/** Un autre projet du même propriétaire, qui appelle celui-ci ou que celui-ci appelle. */
export interface Linked { name: string; sources: Map<string, string> }

export const LINKED_RULE = `

Les fichiers dont le chemin commence par « [nom]/ » viennent d'un autre projet du même propriétaire, lié à celui-ci. calls contient ses appels aux routes concernées, avec les contrôles autour. requests peut aussi viser ce projet.
- Sers-t'en pour trancher : qui peut déclencher l'appel dans l'autre projet, avec quel rôle, et quelles valeurs il choisit.
- Si l'autre projet laisse passer un attaquant réaliste, la faille est exploitable. S'il l'en empêche à chaque appel reçu, elle est latente et non réfutée : le contrôle manque toujours ici.
- L'autre projet n'est qu'une entrée parmi d'autres. Avant de conclure latent, vérifie que la fonction en cause n'est pas aussi appelée ailleurs dans ce projet-ci, par une route ouverte à un client ou à un visiteur : excerpts montre ses usages, sinon demande-les. Si une telle entrée existe, juge la faille par elle.
- Un appel absent de calls n'est pas une preuve qu'il n'existe pas.`;

const BUDGET = 16_000;
const ROUTE = /(?:\.|@)(?:\w+\.)?(?:get|post|put|patch|delete|all|route|api_route)\s*(?:<[^>()]*>)?\(\s*["'`]([^"'`\n]*)["'`]/gi;
const PREFIX = /@Controller\(\s*["'`]([^"'`]*)["'`]|\bAPIRouter\([^)]*?prefix\s*=\s*["']([^"']*)["']/;

/** Les routes déclarées juste au-dessus de chaque faille. */
export function routesOf(source: string, findings: Finding[]): string[] {
  const p = PREFIX.exec(source), prefix = p?.[1] ?? p?.[2] ?? "";
  const all = [...source.matchAll(ROUTE)].map((m) => ({
    line: source.slice(0, m.index).split("\n").length,
    path: `/${prefix}/${m[1]}`.replace(/\/{2,}/g, "/").replace(/(.)\/$/, "$1"),
  }));
  const out = new Set<string>();
  for (const f of findings) {
    const before = all.filter((r) => r.line <= (f.line ?? 1));
    const route = before[before.length - 1] ?? all[0];
    if (route) out.add(route.path);
  }
  return [...out];
}

/** Le même chemin chez l'appelant, où un paramètre est souvent « \${id} ». Rien si aucun mot fixe ne l'identifie. */
export function callPattern(route: string): RegExp | undefined {
  const parts = route.split("/").filter(Boolean);
  const fixed = parts.filter((s) => !/^[:{*]/.test(s));
  if (fixed.join("").length < 4) return undefined;
  const body = parts.map((s) => (/^[:{*]/.test(s) ? "(?:\\$\\{[^}\\n]*\\}|[^/\"'`?\\s]+)" : s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).join("/");
  // Le chemin commence la chaîne, ou suit l'adresse du serveur : « /console/health » n'est pas « /health ».
  return new RegExp(`(?:["'\`}]|https?://[^/\\s"'\`]+)/?${body}(?![\\w/-]|\\$\\{)`);
}

export class LinkedIndex {
  private readonly index: ContextIndex;
  private readonly lookup: Lookup;
  readonly tag: string;

  constructor(private readonly linked: Linked) {
    this.index = new ContextIndex(linked.sources);
    this.lookup = new Lookup(linked.sources);
    this.tag = `[${linked.name}]/`;
  }

  /** Next.js : l'accès à une page est souvent contrôlé dans une page parente ou un middleware, que rien n'importe. */
  private guards(files: string[]): Excerpt[] {
    const paths = new Set<string>();
    for (const file of files) {
      const app = /^(.*?(?:^|\/))app\/.*\/?(?:page|layout|route)\.[jt]sx?$/.exec(file);
      if (!app) continue;
      for (const other of this.linked.sources.keys()) {
        const layout = /^(.*)\/layout\.[jt]sx?$/.exec(other);
        if ((layout && file.startsWith(`${layout[1]}/`)) || new RegExp(`^${app[1]!.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:middleware|proxy)\\.[jt]s$`).test(other)) paths.add(other);
      }
    }
    return [...paths].slice(0, 5).map((file) => ({ file, line: 1, source: this.linked.sources.get(file)!.slice(0, 4_000) }));
  }

  private tagged(list: Excerpt[]): Excerpt[] { return list.map((e) => ({ ...e, file: this.tag + e.file })); }

  /** Les appels à ces routes, puis qui appelle ces appels et les fonctions qu'ils utilisent : le contrôle est souvent là. */
  calls(routes: string[], seen: Set<string>): Excerpt[] {
    const own = new Set<string>(), hits: Excerpt[] = [], around: Excerpt[] = [];
    let left = BUDGET;
    for (const route of routes) {
      const pattern = callPattern(route);
      if (!pattern) continue;
      for (const [file, source] of this.linked.sources) {
        const lines = source.split("\n");
        const at = lines.findIndex((l) => l.length < 2_000 && pattern.test(l));
        if (at < 0) continue;
        const start = Math.max(0, at - 14), text = lines.slice(start, at + 12).join("\n");
        if (own.has(`${file}:${start}`) || text.length > left) continue;
        own.add(`${file}:${start}`);
        left -= text.length;
        hits.push({ file, line: start + 1, source: text });
        const { callers, callees } = neighbours(source, [{ line: at + 1 } as Finding]), near = this.index.near(file);
        const more = [
          ...this.lookup.find(callees, seen, true, Math.min(left, 5_000), new Set([file, ...near.below])),
          ...this.lookup.find(callers, seen, false, Math.min(left, 5_000), near.above),
        ];
        for (const e of more) if (e.source.length <= left) { left -= e.source.length; around.push(e); }
      }
    }
    return this.tagged([...hits, ...around, ...this.guards([...hits, ...around].map((e) => e.file))]);
  }

  find(requests: string[], seen: Set<string>): Excerpt[] {
    return this.tagged(this.lookup.find(requests.map((r) => r.trim().replace(this.tag, "")), seen, false, BUDGET));
  }
}

/** Deux projets liés du même nom seraient confondus dans les preuves. */
export function linkedNames(dirs: string[]): string[] {
  const names = dirs.map((d) => basename(d));
  if (new Set(names).size !== names.length) throw new Error("--with : deux projets liés portent le même nom de dossier.");
  return names;
}
