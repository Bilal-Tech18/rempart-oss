import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ContextIndex } from "./context.js";
import type { Finding } from "./types.js";

export const OWN = new Set([
  "filtre-acces-ecrase", "secret-par-defaut", "secret-par-defaut-python",
  "html-non-assaini", "lien-utilisateur", "sql-concatene", "filtre-mongo-non-type", "champs-non-filtres",
  "sql-concatene-php", "html-non-echappe-php", "html-brut-gabarit", "entree-brute-jsp",
]);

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

/** Une validation, par une bibliothèque ou par une fonction qui en porte le nom. JSON.parse ne vérifie rien. */
const VALIDATES = /\b(?:safeParse|parseAsync|safeParseAsync)\(|(?<!\b(?:JSON|Date|qs|URL|path))\.parse\(|[vV]alidat|[sS]chema|\b(?:Joi|yup|ajv|celebrate|zValidator|plainToInstance|superstruct|valibot)\b/;
const RAW_INPUT = /\b(?:req|request|ctx|c)\.(?:body\b|json\(\)|req\.json\(|formData\(\))|\b(?:formData|form|data)\.get\(\s*["'`]|\bObject\.fromEntries\(/;
const WRITES = /(?:\bdb|\btx|\btrx|[pP]risma)\.\w+\.(?:create|createMany|update|updateMany|upsert)\(|\.(?:insertOne|insertMany|updateOne|findByIdAndUpdate|findOneAndUpdate)\(|\b(?:db|tx|trx)\.(?:insert|update)\(|\bINSERT\s+INTO\b|\bUPDATE\s+\w+\s+SET\b/;
const HANDLER = /^(?:export\s+(?:default\s+)?(?:async\s+)?function\s+\w+|export\s+const\s+\w+\s*=|(?:async\s+)?function\s+\w+|(?:app|router|\w+Router|\w+Routes)\.(?:post|put|patch|delete)\()/;
const BODY = /@Body\(\s*(["'`][^"'`]*["'`])?\s*\)\s*(?:readonly\s+)?(\w+)\s*\??\s*:\s*(\{|[\w.]+)/g;
const LOOSE = new Set(["any", "unknown", "object", "Record", "Partial", "{"]);
const PIPE = /Validat\w{0,40}Pipe\b/;

/** NestJS : un DTO ne vérifie rien sans ValidationPipe, et un ValidationPipe ne vérifie rien sans classe DTO. */
export function unvalidatedBodies(sources: Map<string, string>): Omit<Finding, "id">[] {
  const app = (f: string): string => f.slice(0, f.lastIndexOf("src/") + 1);
  const piped = new Set([...sources].filter(([, s]) => PIPE.test(s) && /useGlobalPipes\(|\bAPP_PIPE\b/.test(s)).map(([f]) => app(f)));
  const out: Omit<Finding, "id">[] = [], idle = new Map<string, { file: string; line: number; files: number }>();
  for (const [file, source] of sources) {
    if (!source.includes("@nestjs/common") || !source.includes("@Body(")) continue;
    const lineOf = (at: number): number => source.slice(0, at).split("\n").length;
    const bodies = [...source.matchAll(BODY)].filter((m) => !VALIDATES.test(source.slice(m.index + m[0].length, m.index + 1_500).split(/\n\s*@(?:Get|Post|Put|Patch|Delete)\(/)[0]!));
    const loose = bodies.filter((m) => !m[1] && LOOSE.has(m[3]!));
    if (loose.length) out.push({
      source: "rempart", rule: "corps-non-type", title: "Corps de requête accepté sans vérification", severity: "medium", file, line: lineOf(loose[0]!.index), verdict: "needs_review",
      explanation: `${loose.length} route(s) de ce fichier déclarent leur corps comme « ${loose[0]![3] === "{" ? "type écrit sur place" : loose[0]![3]} ». NestJS ne peut rien vérifier sans classe DTO, même avec ValidationPipe : tout champ et tout type passent.`,
      fix: "Déclarer une classe DTO avec class-validator, ou valider le corps avec un schéma Zod.",
    });
    const typed = bodies.find((m) => !m[1] && !LOOSE.has(m[3]!) && !["string", "number", "boolean"].includes(m[3]!));
    if (!typed || piped.has(app(file)) || PIPE.test(source)) continue;
    const known = idle.get(app(file));
    if (known) known.files++; else idle.set(app(file), { file, line: lineOf(typed.index), files: 1 });
  }
  for (const { file, line, files } of idle.values()) out.push({
    source: "rempart", rule: "validation-inactive", title: "DTO déclarés mais jamais vérifiés", severity: "medium", file, line, verdict: "needs_review",
    explanation: `${files} contrôleur(s) de cette application reçoivent un DTO, mais aucun ValidationPipe n'a été trouvé, ni global ni local. Sans lui, NestJS ignore les règles du DTO et accepte n'importe quel contenu.`,
    fix: "Ajouter app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })) au démarrage.",
  });
  return out;
}

/** Express, Next.js, Hono : une route ou une action écrit en base des valeurs reçues, sans aucune validation dans son code ni dans les fonctions qu'elle appelle. */
export function unvalidatedWrites(sources: Map<string, string>): Omit<Finding, "id">[] {
  const out: Omit<Finding, "id">[] = [];
  for (const [file, source] of sources) {
    if (!/\.[cm]?[jt]sx?$/.test(file) || CLIENT.test(source) || !RAW_INPUT.test(source) || !WRITES.test(source)) continue;
    const lines = source.split("\n"), starts = lines.flatMap((l, i) => (HANDLER.test(l) ? [i] : []));
    const found = starts.filter((start, k) => {
      const body = lines.slice(start, starts[k + 1] ?? lines.length).join("\n");
      if (!RAW_INPUT.test(body) || !WRITES.test(body) || VALIDATES.test(body)) return false;
      const called = new Set([...body.matchAll(/(?<![.\w$])([A-Za-z_$][\w$]*)\(/g)].map((m) => m[1]!));
      return ![...called].some((name) => [...sources.values()].some((s) => s.includes(name) && VALIDATES.test(bodyOf(s, name))));
    });
    if (found.length) out.push({
      source: "rempart", rule: "ecriture-sans-schema", title: "Valeurs reçues écrites en base sans schéma", severity: "low", file, line: found[0]! + 1, verdict: "needs_review",
      explanation: `${found.length} route(s) ou action(s) de ce fichier écrivent en base des valeurs reçues, sans validation trouvée ni ici ni dans les fonctions appelées : type, longueur et format ne sont pas vérifiés.`,
      fix: "Valider l'entrée avec un schéma (Zod, Joi, Valibot) avant l'écriture.",
    });
  }
  return out;
}
