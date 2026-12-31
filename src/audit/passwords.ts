import { run } from "./scanners.js";
import { readInside } from "./files.js";
import type { Coverage, Finding } from "./types.js";

export const PASSWORD_RULE = "mot-de-passe-en-clair";
const NAME = String.raw`(?:pass(?:word|wd|phrase)?|pwd|mdp|mot[ _-]?de[ _-]?passe)`;
const NAMED = new RegExp(NAME, "i");
/** Affectation, valeur par défaut ou hachage d'un littéral. Les lignes trop longues sont ignorées : code minifié. */
const LITERAL = /(?:[:=(,]|\?\?|\|\|)\s*["'`]([^"'`\s]{8,64})["'`]/g;
const MARKDOWN_VALUE = /`([^`\s]{8,64})`|\|\s*([^|`\s]{8,64})\s*(?=\|)|:\s*\**\s*([^\s`|*]{8,64})\s*$/g;
/** Documentation d'API ou texte d'aide d'un champ. */
const EXAMPLE = /\b(?:example|placeholder)["']?\s*[:=]/;
const MAX_LINE = 1_000;
const FILES = /\.(?:[cm]?[jt]sx?|py|php|rb|go|java|sh|sql|ya?ml|json|toml|ini|md|txt)$/i;
const SKIP = /(?:^|\/)(?:node_modules|dist|build|vendor|\.next|tests?|__tests__|fixtures|mocks?|locales|i18n)\/|(?:package-lock|\.min)\.|[.-](?:test|spec)\.\w+$|(?:^|\/)test_[^/]*$/;
const PLACEHOLDER = /change|example|exemple|placeholder|your|votre|xxx|\*\*\*|\.\.\.|<|>|\$\{|\{\{|process\.env|^\$|:\/\/|^\/|^[\w.-]+@[\w-]+\.\w+$/i;

/** Un mot de passe choisi par une personne : lettres et chiffres, sans être un identifiant de code. */
const looksReal = (v: string): boolean =>
  /[A-Za-z]/.test(v) && /\d/.test(v) && !PLACEHOLDER.test(v) && !/[()[\]\\]/.test(v)
  && (/[^\w]/.test(v) ? /[!@#$%&*?+=-]/.test(v) && !/^[a-z\d]+(?:[-/:.][a-z\d]+)+$/.test(v) : /[A-Z]/.test(v) || /^[a-z]+\d+$/.test(v))
  && !/^[A-Z\d_]+$/.test(v);

/** Lignes contenant un mot de passe en clair. gitleaks les rate : ils sont trop peu aléatoires. */
export function passwordLines(source: string, markdown: boolean): number[] {
  const lines = source.split("\n");
  const found: number[] = [];
  let table = false; // tableau Markdown dont l'en-tête annonce des mots de passe
  lines.forEach((text, i) => {
    if (markdown) table = /^\s*\|/.test(text) && (table || NAMED.test(text));
    if (text.length > MAX_LINE) return;
    // La valeur est parfois sur la ligne qui suit le nom (code formaté).
    const before = lines[i - 1] ?? "";
    const continued = !markdown && before.length <= MAX_LINE && /(?:[=:(,]|\?\?|\|\|)$/.test(before.trimEnd()) && NAMED.test(before);
    if (!NAMED.test(text) && !continued && !table) return;
    if (EXAMPLE.test(text)) return;
    const values = [
      ...[...`${continued ? "=" : ""}${text}`.matchAll(LITERAL)].map((m) => m[1]!),
      ...(markdown ? [...text.matchAll(MARKDOWN_VALUE)].map((m) => m[1] ?? m[2] ?? m[3]!).filter((v) => !v.includes("/")) : []),
    ];
    if (values.some(looksReal)) found.push(i + 1);
  });
  return found;
}

export async function scanPasswords(root: string): Promise<{ findings: Omit<Finding, "id">[]; coverage: Coverage }> {
  const name = "mots de passe";
  const listed = await run("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], root);
  if (listed.code !== 0) return { findings: [], coverage: { name, status: "skipped", detail: "pas un dépôt Git" } };
  const findings: Omit<Finding, "id">[] = [];
  for (const file of listed.stdout.split("\0").filter((f) => FILES.test(f) && !SKIP.test(f))) {
    const source = await readInside(root, file);
    if (source === undefined) continue;
    for (const line of passwordLines(source, /\.(?:md|txt)$/i.test(file))) findings.push({
      source: "rempart", rule: PASSWORD_RULE, title: "Mot de passe en clair dans le dépôt", severity: "high", file, line, verdict: "needs_review",
      explanation: "Un mot de passe semble écrit en clair. Sa valeur est masquée ici. S'il sert en production, toute personne ayant accès au dépôt peut se connecter.",
      fix: "Changer ce mot de passe partout où il sert, puis le lire dans une variable d'environnement sans valeur par défaut. L'historique Git le garde.",
    });
  }
  return { findings, coverage: { name, status: "ok", detail: `${findings.length} résultat(s)` } };
}

/** Lignes à masquer avant tout envoi à une IA. */
export const isSecret = (f: Pick<Finding, "source" | "rule">): boolean => f.source === "gitleaks" || f.rule === PASSWORD_RULE || f.rule.startsWith("rempart.secret-par-defaut");
