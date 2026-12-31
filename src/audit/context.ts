import { posix } from "node:path";

export interface ContextFile { file: string; source: string }

const IMPORT = /(?:from|import|require\()\s*\(?["']([^"']+)["']/g;
const PY_FROM = /^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]{0,4000}\)|[^\n#]+)/gm;
const PY_IMPORT = /^[ \t]*import[ \t]+([\w., \t]+)/gm;
const EXT = [".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cjs"];
/** Un importateur n'aide que s'il pose une protection sur les routes qu'il enregistre. */
const WIRING = /\baddHook\(|\bpreHandler\b|\bonRequest\b|@UseGuards\(|\buseGlobalGuards\(|\.use\(|\binclude_router\(|\badd_middleware\(|\bbefore_request\b/;
const SECURITY = /(?:auth|session|guard|permission|middleware|signature|\bsign\b|api-?key|access|limit|vault|polic|scope|proxy|dependencies)[^/]*$/i;
/** Stratégies Passport et gardes globales de NestJS : actives sur les routes sans être importées par elles. */
const AMBIENT = /extends\s+PassportStrategy\(|\bAPP_GUARD\b/;
const NEST = /@(?:Controller|WebSocketGateway|Injectable)\(/;
const MAX_TOTAL = 40_000, MAX_FILE = 16_000;

/** Gros fichier : le début, puis les fonctions que le code relu appelle. Le début seul cache souvent le contrôle cherché. */
function focus(full: string, caller: string, size: number): string {
  if (full.length <= size) return full;
  const names = new Set([...caller.matchAll(/\.(\w{3,})\s*\(|\b(\w{3,})\s*\(/g)].map((m) => m[1] ?? m[2]!));
  const lines = full.split("\n");
  const keep = new Set<number>();
  let left = size;
  const add = (from: number, to: number): void => {
    for (let i = Math.max(0, from); i <= to && i < lines.length; i++) {
      if (keep.has(i)) continue;
      if (lines[i]!.length + 1 > left) return;
      keep.add(i); left -= lines[i]!.length + 1;
    }
  };
  add(0, 30);
  lines.forEach((text, i) => {
    const name = text.length < 500 ? /^\s*(?:(?:export|public|private|protected|static|async|default)\s+)*(?:function\s+|const\s+|def\s+)?(\w+)\s*(?:=\s*(?:async\s*)?)?\(/.exec(text)?.[1] : undefined;
    // Un simple appel « foo(); » n'est pas une définition.
    if (name && names.has(name) && !/;\s*$/.test(text)) add(i - 3, i + 45);
  });
  add(0, lines.length);
  const out: string[] = [];
  let previous = -1;
  for (const i of [...keep].sort((a, b) => a - b)) {
    if (i !== previous + 1) out.push("[… PARTIE NON FOURNIE …]");
    out.push(lines[i]!);
    previous = i;
  }
  return `${out.join("\n")}\n[FICHIER TRONQUÉ]`;
}

/**
 * Fichiers à joindre à la revue : ceux qui enregistrent la route (hooks, gardes), puis ceux qu'elle importe.
 * Sans eux, l'IA signale comme absents des contrôles placés ailleurs.
 */
export class ContextIndex {
  private readonly imports = new Map<string, string[]>();
  private readonly importers = new Map<string, string[]>();
  private readonly ambient: string[] = [];

  constructor(private readonly sources: Map<string, string>) {
    for (const [file, source] of sources) {
      if (AMBIENT.test(source)) this.ambient.push(file);
      const found = file.endsWith(".py") ? this.python(source, file) : [...source.matchAll(IMPORT)].map((m) => this.resolve(m[1]!, file));
      const targets = [...new Set(found.filter((f): f is string => !!f && f !== file))];
      this.imports.set(file, targets);
      for (const t of targets) this.importers.set(t, [...(this.importers.get(t) ?? []), file]);
    }
  }

  /** « from a.b import c » : c est un module (a/b/c.py) ou un nom défini dans a/b.py. */
  private python(source: string, from: string): Array<string | undefined> {
    const module = (path: string): string | undefined => [`${path}.py`, `${path}/__init__.py`].find((p) => this.sources.has(p));
    const find = (name: string): string | undefined => {
      const dots = /^\.*/.exec(name)![0].length;
      const path = name.slice(dots).replaceAll(".", "/");
      let dir = posix.dirname(from);
      if (dots) {
        for (let i = 1; i < dots; i++) dir = posix.dirname(dir);
        return module(posix.join(dir, path));
      }
      // Import absolu : la racine du paquet est l'un des dossiers parents.
      for (; ; dir = posix.dirname(dir)) {
        const hit = module(posix.join(dir, path));
        if (hit || dir === "." || dir === "/") return hit;
      }
    };
    const names = (list: string): string[] => list.replace(/#.*$/gm, "").replace(/[()\\]/g, " ").split(",").map((n) => n.trim().split(/\s+/)[0]!).filter((n) => /^[\w.]+$/.test(n));
    return [
      ...[...source.matchAll(PY_FROM)].flatMap((m) => {
        const base = m[1]!, sep = base.endsWith(".") ? "" : ".";
        const modules = names(m[2]!).map((n) => find(`${base}${sep}${n}`));
        return modules.some((x) => !x) || !modules.length ? [...modules, /^\.*$/.test(base) ? undefined : find(base)] : modules;
      }),
      ...[...source.matchAll(PY_IMPORT)].flatMap((m) => names(m[1]!).map(find)),
    ];
  }

  private resolve(spec: string, from: string): string | undefined {
    const bases: string[] = [];
    if (spec.startsWith(".")) bases.push(posix.join(posix.dirname(from), spec));
    else if (/^[@~]\//.test(spec)) {
      // Alias « @/ » : racine du paquet ou son dossier src, en remontant depuis le fichier.
      for (let dir = posix.dirname(from); ; dir = posix.dirname(dir)) {
        bases.push(posix.join(dir, "src", spec.slice(2)), posix.join(dir, spec.slice(2)));
        if (dir === "." || dir === "/") break;
      }
    }
    for (const base of bases) {
      const stem = base.replace(/\.[cm]?jsx?$/, "");
      for (const path of [base, ...EXT.map((e) => stem + e), ...EXT.map((e) => `${base}/index${e}`)]) if (this.sources.has(path)) return path;
    }
    return undefined;
  }

  /** Fichiers à deux imports de distance au plus. below inclut ce que l'appelant importe : c'est lui qui injecte les services. */
  near(file: string): { above: Set<string>; below: Set<string> } {
    const reach = (next: Map<string, string[]>): Set<string> => {
      const first = next.get(file) ?? [];
      return new Set([...first, ...first.flatMap((f) => next.get(f) ?? [])]);
    };
    const injected = this.importers.get(file)?.flatMap((f) => this.importsOf(f)) ?? [];
    return { above: reach(this.importers), below: new Set([...reach(this.imports), ...injected]) };
  }
  importsOf(file: string): string[] { return this.imports.get(file) ?? []; }

  for(file: string): ContextFile[] {
    const wiring = (this.importers.get(file) ?? []).filter((f) => WIRING.test(this.sources.get(f)!));
    const direct = this.imports.get(file) ?? [];
    const security = direct.filter((f) => SECURITY.test(f));
    const nested = [...wiring, ...direct].flatMap((f) => this.imports.get(f) ?? []).filter((f) => SECURITY.test(f));
    const own = this.sources.get(file) ?? "";
    const root = file.split("/").slice(0, 2).join("/"); // même application, dans un dépôt qui en contient plusieurs
    const ambient = NEST.test(own) ? this.ambient.filter((f) => f.startsWith(`${root}/`)).slice(0, 4) : [];
    const out: ContextFile[] = [];
    let left = MAX_TOTAL;
    for (const f of new Set([...wiring, ...ambient, ...security, ...nested, ...direct])) {
      if (f === file || left < 500) continue;
      const full = this.sources.get(f)!;
      const size = Math.min(full.length, MAX_FILE, left);
      out.push({ file: f, source: focus(full, own, size) });
      left -= size;
    }
    return out;
  }
}
