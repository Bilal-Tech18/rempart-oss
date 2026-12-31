/** Textes déjà décodés, en minuscules, commentaires SQL retirés. Chaque répétition est bornée : un texte piégé ne doit pas ralentir le serveur. */
const RULES: ReadonlyArray<readonly [string, RegExp]> = [
  ["sqli", /['"`)]\s{0,5}(?:or|and)\s{1,5}['"(]?\w{1,20}['")]?\s{0,5}(?:=|like\b|<|>)/],
  // « 1 or 1=1 » : les deux côtés égaux, sinon une phrase avec un calcul suffirait.
  ["sqli", /\b(?:or|and)\s{1,5}\(?\s{0,3}(\d{1,10})\s{0,3}=\s{0,3}\1\b/],
  ["sqli", /\bunion\s{1,5}(?:all\s{1,5})?select\s{1,5}[\w*'"(@]{1,40}\s{0,5}(?:,|from\b|--|$)/],
  ["sqli", /['")]\s{0,5};\s{0,5}(?:drop|insert|update|delete|alter)\s{1,5}\w/],
  ["sqli", /;\s{0,5}(?:(?:drop|alter|truncate)\s{1,5}(?:table|database)\s{1,5}\w|delete\s{1,5}from\s{1,5}\w|insert\s{1,5}into\s{1,5}\w|update\s{1,5}\w{1,40}\s{1,5}set\s)/],
  // « admin'-- » : guillemet collé à un mot, puis commentaire en fin de valeur.
  ["sqli", /\w'\)?\s{0,2}(?:--|#)[\s-]{0,3}(?:$|&)/],
  ["sqli", /\b(?:pg_sleep|waitfor\s{1,5}delay|benchmark|sleep)\s{0,3}\(?\s{0,3}['"]?\d{1,9}.{0,20}(?:--|#|\))\s{0,3}(?:--|#)/],
  ["sqli", /\b(?:select|and|or)\s{0,3}\(?\s{0,3}(?:pg_)?sleep\s{0,3}\(\s{0,3}\d|\bbenchmark\s{0,3}\(\s{0,3}\d{4,}\s{0,3},/],
  ["sqli", /\b(?:extractvalue|updatexml)\s{0,3}\(\s{0,3}[\w'"]{1,20}\s{0,3},|\binformation_schema\s{0,3}\.\s{0,3}(?:tables|columns|schemata)\b|\bxp_cmdshell\b|\binto\s{1,5}(?:out|dump)file\s{0,3}['"]/],
  ["sqli", /['")]\s{0,5}(?:order|group)\s{1,5}by\s{1,5}\d{1,4}\s{0,5}(?:--|#|,|$|&)|['"]\s{0,3}\|\|\s{0,3}\(?\s{0,3}select\b/],
  ["traversal", /(?:\.\.[/\\]){2,}/],
  ["traversal", /(?:^|[=/\\])etc[/\\](?:passwd|shadow)\b/],
  ["ssti", /(?:\{\{|[$#]\{|<%=)\s{0,5}(?:\d{1,6}\s{0,3}\*\s{0,3}\d{1,6}|[\w.]{0,40}(?:__class__|constructor|process\.env))/],
  ["command", /(?:[;|&`]|\$\()\s{0,5}(?:curl|wget|nc|bash|sh|powershell)(?:\s{1,5}[-/|\w]|\s{0,3}[;)`]|$)/],
  // Mots courants ailleurs (id, cat, ls) : seulement suivis de ce qu'attend un terminal. « &id » est un paramètre d'URL.
  ["command", /(?:[;|]|&&|&\s{1,3}|\$\()\s{0,5}(?:id|whoami|uname|ls|pwd|netstat)(?:\s{1,3}-\w|\s{0,3}(?:[;)&]|$))/],
  ["command", /(?:[;|&`]|\$\()\s{0,5}cat\s{1,5}(?:[/~.*$-]|\w{1,40}\.\w)/],
  ["command", /\bgetruntime\s{0,3}\(\s{0,3}\)\s{0,3}\.\s{0,3}exec\b/],
  ["xss", /<script(?:\s[^>]{0,200})?>[^<]{0,200}[(=`]|<script\s[^>]{0,200}src\s{0,3}=|\bon(?:error|load)\s{0,3}=\s{0,3}['"]?\w{1,30}\(/],
  // N'importe quel « on… » dans une balise, ou qui sort d'un attribut par un guillemet.
  ["xss", /<[a-z][^<>]{0,300}[\s/"']on[a-z]{3,20}\s{0,3}=\s{0,3}["']?[^\s"'<>]/],
  ["xss", /["']\s{0,5}on[a-z]{3,20}\s{0,3}=\s{0,3}["']?[\w$.]{1,40}[(`]/],
  ["xss", /\bjava[\t\r\n]{0,3}script\s{0,3}:(?!void\(0\))[^\s]{0,100}[(`=]/],
  ["xss", /<iframe\b[^<>]{0,300}\bsrcdoc\s{0,3}=|\bdata:text\/html[^,\s]{0,40},/],
  ["xxe", /<!entity\s{1,5}[%\w\s]{1,40}\s(?:system|public)\s/],
  ["ssrf", /\/\/(?:169\.254\.169\.254|metadata\.google\.internal)\b/],
  ["nosql", /(?:"|\[)\$(?:ne|eq|gte?|lte?|n?in|regex|where|exists|or|and|nor|not|expr|function)(?:"\s{0,3}:|\])/],
  ["prototype", /(?:"|\[|[?&])__proto__(?:"\s{0,3}:|\]|\[|\.)|\bconstructor(?:\]\[|\[|\.)prototype\b/],
  ["jndi", /\$\{jndi:/],
];

const TAIL = 4096;
const MAX_TOTAL = 65_536;

/** Séquence par séquence, comme le serveur : un « % » invalide ailleurs dans l'URL ne doit pas masquer la charge. */
function decodeRun(run: string): string {
  try { return decodeURIComponent(run); } catch {
    return run.replace(/%(..)/g, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
  }
}

function decode(value: string): string {
  let out = value;
  for (let i = 0; i < 3; i++) {
    const next = out.replace(/\+/g, " ").replace(/(?:%[0-9a-f]{2})+/gi, decodeRun);
    if (next === out) break;
    out = next;
  }
  // « union/**/select » et « /*!50000select*/ » : la base lit les mots, pas les commentaires.
  return out.toLowerCase().replace(/\/\*(?!!)[^*]{0,200}\*\//g, " ").replace(/\/\*!\d{0,6}|\*\//g, " ");
}

/** Aplatit une valeur en textes, avec des bornes strictes de taille et de profondeur. */
export function collectText(value: unknown): string[] {
  const out: string[] = [];
  let budget = MAX_TOTAL;
  const visit = (v: unknown, depth: number): void => {
    if (budget <= 0 || depth > 8) return;
    if (typeof v === "string") {
      // Tout le texte dans la limite du budget, et toujours la fin : un remplissage ne masque pas la charge.
      const chunks = v.length > budget ? [v.slice(0, budget), v.slice(-TAIL)] : [v];
      for (const c of chunks) { out.push(c); budget -= c.length; }
    } else if (v && typeof v === "object" && !Buffer.isBuffer(v)) {
      for (const [k, child] of Object.entries(v)) {
        if (budget <= 0) return;
        budget -= k.length + 1;
        // Un nom de champ peut porter la charge : opérateur MongoDB, prototype, ou texte libre.
        if (/[^\w.-]/.test(k) || k === "__proto__") out.push(`"${k.slice(0, 200)}":`);
        visit(child, depth + 1);
      }
    }
  };
  visit(value, 0);
  return out;
}

export function findAttack(texts: string[]): string | undefined {
  for (const text of texts) {
    const normalized = decode(text);
    for (const [name, pattern] of RULES) if (pattern.test(normalized)) return name;
  }
  return undefined;
}
