import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ContextIndex } from "./context.js";
import type { Finding } from "./types.js";

export const OWN = new Set(["filtre-acces-ecrase", "secret-par-defaut", "secret-par-defaut-python"]);

/** Règles maison, à côté des sources ou du code compilé. */
export function ownRules(): string {
  for (let dir = dirname(fileURLToPath(import.meta.url)); ; dir = dirname(dir)) {
    const path = join(dir, "rules", "rempart.yml");
    if (existsSync(path)) return path;
    if (dir === dirname(dir)) throw new Error("rules/rempart.yml introuvable : installation incomplète");
  }
}

const GLOBAL = /APP_GUARD[\s\S]{0,200}Throttler\w*Guard|Throttler\w*Guard[\s\S]{0,200}APP_GUARD|useGlobalGuards\([^)]*Throttler/;

/** NestJS : @Throttle ne limite rien si aucun ThrottlerGuard n'est actif. Une règle par fichier ne peut pas le voir. */
export function idleThrottles(sources: Map<string, string>): Omit<Finding, "id">[] {
  const app = (f: string): string => f.slice(0, f.lastIndexOf("src/") + 1);
  const covered = new Set([...sources].filter(([, s]) => GLOBAL.test(s)).map(([f]) => app(f)));
  const out: Omit<Finding, "id">[] = [];
  for (const [file, source] of sources) {
    if (!source.includes("@nestjs/throttler") || covered.has(app(file)) || /@UseGuards\([^)]*Throttler\w*Guard/.test(source)) continue;
    const line = source.split("\n").findIndex((l) => /^\s*@Throttle\(/.test(l)) + 1;
    if (line) out.push({
      source: "rempart", rule: "limite-inactive", title: "Limite de débit déclarée mais inactive", severity: "medium", file, line, verdict: "needs_review",
      explanation: "Ce fichier utilise @Throttle, mais aucun ThrottlerGuard n'a été trouvé, ni ici ni au niveau de l'application. Sans lui, NestJS n'applique aucune limite : un code ou un mot de passe peut être essayé sans fin.",
      fix: "Ajouter @UseGuards(ThrottlerGuard) au contrôleur, ou déclarer ThrottlerGuard comme APP_GUARD.",
    });
  }
  return out;
}

const PAGE = /^(.*?(?:^|\/)app\/(?:.*\/)?)page\.[jt]sx?$/, LAYOUT = /^(.*?(?:^|\/)app\/(?:.*\/)?)layout\.[jt]sx?$/;
const CLIENT = /^\s*["']use client["']/;
/** Un appel dont le nom dit qu'il contrôle, ou une session lue puis suivie d'un refus. */
const CHECKS = /\b((?:require|assert|ensure|protect|guard|authorize|check)[A-Z]\w*)\(/g;
const SESSION = /\b(?:auth|getServerSession|getSession\w*|getCurrentUser|currentUser|getUser|verifySession|cookies)\(/;
const REFUSES = /\b(?:redirect|permanentRedirect|notFound|forbidden|unauthorized)\(/;
const RIGHTS = /\b(?:role|roles|permissions?|isAdmin|session)\b/;
/** Le corps d'une fonction de haut niveau. */
const bodyOf = (source: string, name: string): string => {
  const at = source.search(new RegExp(`(?:function|const|let)\\s+${name.replace(/\$/g, "\\$")}\\b`));
  if (at < 0) return "";
  const lines = source.slice(at).split("\n").slice(0, 40), end = lines.findIndex((l, i) => i > 0 && /^\S/.test(l) && !/^[})\]]+\s*(?::.*)?\{$/.test(l));
  // S'arrêter à la fin de la fonction : la suivante peut contenir un contrôle qui ne sert pas ici.
  return lines.slice(0, end < 0 ? lines.length : end).join("\n");
};

/**
 * Le code contrôle-t-il l'accès ? Le nom ne suffit pas : « requireWorkspace » peut seulement choisir un espace.
 * On lit donc la fonction quand elle est dans le dépôt, et on ne croit son nom que si elle vient d'une bibliothèque.
 */
function guardIn(sources: Map<string, string>): (code: string) => boolean {
  const known = new Map<string, boolean>();
  const real = (name: string): boolean => {
    if (known.has(name)) return known.get(name)!;
    known.set(name, false); // deux fonctions qui s'appellent l'une l'autre
    const bodies = [...sources.values()].filter((s) => s.includes(name)).map((s) => bodyOf(s, name)).filter(Boolean);
    const ok = !bodies.length || bodies.some((b) => SESSION.test(b) || RIGHTS.test(b) || guards(b.replace(name, "")));
    known.set(name, ok);
    return ok;
  };
  const guards = (code: string): boolean => (SESSION.test(code) && REFUSES.test(code)) || [...code.matchAll(CHECKS)].some((m) => real(m[1]!));
  return guards;
}

/**
 * Next.js : un layout qui redirige n'empêche pas la page de s'exécuter. Ses données partent quand même dans la réponse,
 * et une navigation partielle peut se passer du layout. Vérifié sur Next.js 16.
 */
export function layoutOnlyPages(sources: Map<string, string>): Omit<Finding, "id">[] {
  const guards = guardIn(sources);
  const layouts = [...sources].flatMap(([file, s]) => { const m = LAYOUT.exec(file); return m && !CLIENT.test(s) && guards(s) ? [{ file, dir: m[1]! }] : []; });
  if (!layouts.length) return [];
  const index = new ContextIndex(sources), out: Omit<Finding, "id">[] = [];
  for (const [file, source] of sources) {
    const dir = PAGE.exec(file)?.[1];
    const layout = dir && layouts.filter((l) => dir.startsWith(l.dir)).sort((a, b) => b.dir.length - a.dir.length)[0];
    if (!layout || CLIENT.test(source) || guards(source) || SESSION.test(source)) continue;
    const at = source.search(/export\s+default\b/), body = at < 0 ? source : source.slice(at);
    // Les fonctions importées et appelées ici : sans elles, la page n'a pas de donnée à protéger.
    const imported = new Set([...source.matchAll(/import\s*(?:type\s)?[^;]*?\{([^}]*)\}\s*from/g)].flatMap((m) => m[1]!.split(",").map((n) => n.trim().split(/\s+as\s+/).pop()!)));
    const called = [...body.matchAll(/(?<![.\w$])([A-Za-z_$][\w$]*)\(/g)].map((m) => m[1]!).filter((n) => imported.has(n));
    const loads = /\bawait\b/.test(body.replace(/await\s+(?:props\.)?(?:params|searchParams)\b/g, "")) && (called.length > 0 || /\b(?:db|prisma)\.|\bfetch\(/.test(body));
    if (!loads || index.importsOf(file).some((f) => called.some((n) => guards(bodyOf(sources.get(f)!, n))))) continue;
    out.push({
      source: "rempart", rule: "page-sans-controle", title: "Page Next.js protégée seulement par son layout", severity: "medium", file, line: source.slice(0, Math.max(at, 0)).split("\n").length, verdict: "needs_review",
      explanation: `Le contrôle d'accès est dans ${layout.file}, pas dans la page ni dans les fonctions qu'elle appelle. Next.js exécute la page même quand le layout redirige : ses données peuvent partir dans la réponse vers une personne sans le droit requis.`,
      fix: "Appeler le même contrôle au début de la page, ou mieux, dans la fonction qui lit les données.",
    });
  }
  return out;
}
