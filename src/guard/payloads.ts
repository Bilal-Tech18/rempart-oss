const RULES: ReadonlyArray<readonly [string, RegExp]> = [
  ["sqli", /['"`)]\s{0,5}(?:or|and)\s{1,5}['"(]?\w{1,20}['")]?\s{0,5}(?:=|like\b|<|>)/],
  ["sqli", /\bunion\s{1,5}(?:all\s{1,5})?select\s{1,5}[\w*'"(@]{1,40}\s{0,5}(?:,|from\b|--|$)/],
  ["sqli", /['")]\s{0,5};\s{0,5}(?:drop|insert|update|delete|alter)\s{1,5}\w/],
  ["sqli", /\b(?:pg_sleep|waitfor\s{1,5}delay|benchmark|sleep)\s{0,3}\(?\s{0,3}['"]?\d{1,9}.{0,20}(?:--|#|\))\s{0,3}(?:--|#)/],
  ["traversal", /(?:\.\.[/\\]){2,}/],
  ["traversal", /(?:^|[=/\\])etc[/\\](?:passwd|shadow)\b/],
  ["ssti", /(?:\{\{|\$\{|<%=)\s{0,5}(?:\d{1,6}\s{0,3}\*\s{0,3}\d{1,6}|[\w.]{0,40}(?:__class__|constructor|process\.env))/],
  ["command", /(?:[;|&`]|\$\()\s{0,5}(?:cat|curl|wget|id|whoami|nc|bash|sh|powershell)(?:\s{1,5}[-/|\w]|\s{0,3}[;)`]|$)/],
  ["xss", /<script(?:\s[^>]{0,200})?>[^<]{0,200}[(=]|<script\s[^>]{0,200}src\s{0,3}=|\bon(?:error|load)\s{0,3}=\s{0,3}['"]?\w{1,30}\(/],
  ["ssrf", /\/\/(?:169\.254\.169\.254|metadata\.google\.internal)\b/],
  ["nosql", /"\$(?:ne|gt|where|regex)"\s{0,3}:/],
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
  for (let i = 0; i < 2; i++) {
    const next = out.replace(/\+/g, " ").replace(/(?:%[0-9a-f]{2})+/gi, decodeRun);
    if (next === out) break;
    out = next;
  }
  return out.toLowerCase();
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
        if (k.startsWith("$")) out.push(`"${k.slice(0, 64)}":`);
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
