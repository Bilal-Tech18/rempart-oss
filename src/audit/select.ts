import { ContextIndex } from "./context.js";
import type { Finding } from "./types.js";

/** Nombre de fichiers relus par défaut. */
export const MAX_FILES = 130;
/** Nombre de fichiers relus deux fois avec --double. */
export const TWICE = 30;
export const CODE = /\.(?:[cm]?[jt]sx?|py|php|rb|go|java|vue|svelte|jspf?|ejs|hbs)$/;
const WRITE = /["']use server["']|export (?:async )?function (?:POST|PUT|PATCH|DELETE)\b|\b(?:app|router|scope)\.(?:post|put|patch|delete)\(|@(?:Post|Put|Patch|Delete)(?:Mapping)?\(|\bRoute::(?:post|put|patch|delete)\(/;
const ENTRY = /@(?:Controller|Get|Post|Put|Patch|Delete|(?:Get|Request)Mapping)\(|\bRoute::(?:get|any|match)\(|\b(?:app|router)\.(?:get|post|put|patch|delete|use)\(|export (?:async )?function (?:GET|POST|PUT|PATCH|DELETE)\b|["']use server["']|@(?:app|router|bp)\.(?:route|get|post|put|patch|delete)\(/;

/** HTML écrit sans échappement, en React, Vue, Svelte, Angular ou directement dans la page. */
const RAW_HTML = /dangerouslySetInnerHTML|\.(?:inner|outer)HTML\s{0,5}\+?=|\binsertAdjacentHTML\(|\bdocument\.write\(|\bv-html\s{0,5}=|\{@html\b|\bbypassSecurityTrust\w+\(|<%-(?!\s{0,5}include\b)|\{\{\{|\{!!/;

/** Ce que fait un fichier sans route, et le poids du risque. Chaque famille compte une fois. */
const RISKS: Array<[number, RegExp]> = [
  // Définit un contrôle de sécurité : une erreur ici touche tout ce qui s'appuie dessus
  [5, /(?:function|const|def|async)\s+(?:assert|sanitize|escape|verify|encrypt|decrypt|authenticate|authorize|require[A-Z]|restrict|redact|isPrivate|isAllowed|isPublic|check(?:Access|Permission|Auth))\w*/],
  // Exécution de code ou de HTML
  [4, /\bchild_process\b|\b(?:execFile|execSync|spawn)\(|\beval\(|new Function\(|\bsubprocess\b|os\.system\(/],
  [4, RAW_HTML],
  // Paramètres lus sans passer par un framework (PHP, JSP)
  [4, /\$_(?:GET|POST|REQUEST|COOKIE)\b|\brequest\.getParameter\(|\$\{\s{0,5}param\b/],
  // Chiffrement, signatures, mots de passe
  [4, /create(?:Cipheriv|Decipheriv|Hmac|Sign|Verify)\(|timingSafeEqual|\b(?:pbkdf2|scrypt|bcrypt|argon2|jwt|jsonwebtoken|hashlib|Fernet)\b/i],
  // Appels sortants
  [3, /\b(?:fetch|fetcher|doFetch)\(|\baxios\b|\bundici\b|\bhttps?\.request\(|\bnet\.connect\(|\brequests\.(?:get|post)\(|\bdns\b/],
  // Droits et cloisonnement
  [3, /\b(?:role|roles|permissions?|isAdmin|requireAdmin|authorize|can[A-Z]\w+)\b/],
  [2, /\b(?:userId|clientId|tenantId|ownerId|workspaceId|accountId|organizationId)\b/],
  // Base de données
  [2, /\.(?:findMany|findFirst|findUnique|updateMany|deleteMany|upsert)\(|\b(?:db|prisma|tx|scope)\.\w+(?:\.\w+)?\(|\$queryRaw|\bsql`|\.query\(/],
  // Outils et consignes d'un modèle d'IA : une donnée externe peut y devenir un ordre
  [3, /@anthropic-ai|\bopenai\b|\bgenerateText\(|\b(?:define)?[tT]ool\(|system_?prompt/i],
  // Fichiers et données venues de l'extérieur
  [2, /\b(?:writeFile|createWriteStream|createReadStream|unlink|sendFile)\b|\bmultipart\b/],
  [1, /\b(?:DOMParser|parseHTML|unserialize|yaml\.load|pickle)\b|new URL\(|new RegExp\(/],
];
/** Vues Python déclarées par une classe (Django, DRF, Flask) : aucune route n'apparaît dans leur fichier. */
const PY_VIEW = /^class \w+\([^)]*(?:View|ViewSet|Resource|MethodView|RequestHandler)\w*\b[^)]*\):|^\s*(?:async )?def (?:get|post|put|patch|delete)\(self|\brequest\.(?:user|POST|GET|data|args|form|json)\b/m;
/** Ce que le nom d'un fichier annonce. */
const NAMED = /auth|permission|access|token|session|credential|secur|secret|crypt|polic(?:y|ies)|guard|sanit|valid|whitelist|allow|proxy|network|admin|tenant|saml|jwt|login|password|upload|webhook/i;
/** Interface affichée dans le navigateur : elle ne protège rien et n'a pas de secret. */
const BROWSER = /^\s*["']use client["']|^\s*<(?:script|template|style)\b(?![^>]{0,200}\bserver\b)/;

/** Le fichier déclare-t-il une route ou une action appelable de l'extérieur ? */
export const isEntry = (source: string): boolean => ENTRY.test(source) || WRITE.test(source);

/** Composant de navigateur, sans route, ni action, ni HTML brut : c'est là que naissent la plupart des XSS. */
export const isInterface = (source: string): boolean => BROWSER.test(source) && !isEntry(source) && !RAW_HTML.test(source);

/** Rien à y chercher : migrations, traductions, exemples, outillage. */
const GENERATED = /(?:^|\/)(?:migrations|locales?|i18n|examples?|docs?|scripts|benchmarks?|fixtures|stories|e2e|spec)\/|\.(?:stories|config|generated)\.\w+$/;

const riskOf = (source: string): number =>
  BROWSER.test(source) ? (RAW_HTML.test(source) ? 4 : 0) : RISKS.reduce((sum, [weight, sign]) => sum + (sign.test(source) ? weight : 0), PY_VIEW.test(source) ? 4 : 0);

/** Fichiers à relire deux fois : ceux qui cumulent le plus de risques, routes comprises. */
export function mostSensitive(files: string[], sources: Map<string, string>, count = TWICE): Set<string> {
  return new Set(files.map((file) => ({ file, risk: riskOf(sources.get(file) ?? "") + (WRITE.test(sources.get(file) ?? "") ? 3 : 0) }))
    .filter((f) => f.risk >= 4).sort((a, b) => b.risk - a.risk || a.file.localeCompare(b.file)).slice(0, count).map((f) => f.file));
}

/** Fichiers à relire, du plus sensible au moins sensible. Un fichier absent de la liste n'est relu que si l'IA le choisit. */
export const rankFiles = (sources: Map<string, string>, findings: Finding[]): string[] => rank(sources, findings).map((c) => c.file);

/** `weak` : relu s'il reste de la place, sans compter comme un manque sinon. */
export function rank(sources: Map<string, string>, findings: Finding[]): Array<{ file: string; weak: boolean }> {
  const flagged = new Set(findings.filter((f) => f.source === "semgrep").map((f) => f.file));
  const code = [...sources].filter(([file]) => CODE.test(file));
  const entries = new Set(code.filter(([, s]) => isEntry(s)).map(([f]) => f));
  const index = new ContextIndex(sources);
  // Code atteint depuis une route, directement ou par un intermédiaire.
  const near = new Set([...entries].flatMap((f) => index.importsOf(f)));
  const reached = new Set([...near, ...[...near].flatMap((f) => index.importsOf(f))]);

  const candidates: Array<{ file: string; rank: number }> = [];
  for (const [file, source] of code) {
    const alert = flagged.has(file) ? 1 : 0;
    if (entries.has(file)) {
      // Les points d'entrée d'abord, ceux qui écrivent en tête.
      candidates.push({ file, rank: 200 + (WRITE.test(source) ? 4 : 2) + alert });
      continue;
    }
    const risk = riskOf(source);
    // Un seul indice faible ne suffit pas : presque tout fichier cite un identifiant.
    if (risk >= 4 || alert) candidates.push({ file, rank: risk + (near.has(file) ? 3 : reached.has(file) ? 1 : 0) + alert * 100 });
  }
  // Place restante : les fichiers aux indices plus faibles, plutôt que rien.
  const taken = new Set(candidates.map((c) => c.file));
  for (const [file, source] of code) {
    if (taken.has(file) || BROWSER.test(source) || GENERATED.test(file)) continue;
    const words = file.split("/");
    const named = NAMED.test(words.at(-1)!) ? 3 : NAMED.test(words.slice(-3, -1).join("/")) ? 1 : 0;
    const weak = riskOf(source) + named + (near.has(file) ? 2 : reached.has(file) ? 1 : 0) + (source.length > 4000 ? 1 : 0);
    if (weak >= 2) candidates.push({ file, rank: weak / 100 });
  }
  return candidates.sort((a, b) => b.rank - a.rank || a.file.localeCompare(b.file)).map((c) => ({ file: c.file, weak: c.rank < 1 }));
}
