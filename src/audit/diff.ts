import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { redact } from "./ai.js";
import { run, secretsOf } from "./scanners.js";
import { CODE, isInterface, rankFiles } from "./select.js";
import type { Finding } from "./types.js";

const MAX_PATCH = 20_000, MAX_OLD = 200_000;

export interface Changes {
  /** Commit de départ : là où la branche s'est séparée de la base. */
  commit: string;
  /** Fichier actuel → son ancien nom, ou undefined s'il est nouveau. */
  files: Map<string, string | undefined>;
  removed: string[];
}

const git = async (root: string, args: string[]): Promise<string> => {
  const r = await run("git", args, root);
  if (r.code !== 0) throw new Error(r.stderr.trim().slice(0, 200) || `git ${args[0]} a échoué`);
  return r.stdout;
};

/** Tout ce qui sépare le dossier de travail de la base, y compris ce qui n'est pas encore commité. */
export async function changesSince(root: string, base: string): Promise<Changes> {
  const target = await run("git", ["rev-parse", "--verify", "--quiet", "--end-of-options", `${base}^{commit}`], root);
  if (target.code !== 0) throw new Error(`--diff : « ${base} » est introuvable dans ce dépôt Git.`);
  const fork = await run("git", ["merge-base", target.stdout.trim(), "HEAD"], root);
  if (fork.code !== 0) throw new Error(`--diff : aucun ancêtre commun avec « ${base} ». Si le clone est partiel, lancez d'abord git fetch --unshallow.`);
  const commit = fork.stdout.trim();
  const files = new Map<string, string | undefined>(), removed: string[] = [];
  const parts = (await git(root, ["diff", "--name-status", "-z", "-M", "--relative", "--no-ext-diff", "--no-textconv", commit, "--"])).split("\0");
  for (let i = 0; i + 1 < parts.length;) {
    const status = parts[i++]!, first = parts[i++]!;
    if (/^[RC]/.test(status)) files.set(parts[i++]!, first);
    else if (status === "D") removed.push(first);
    else files.set(first, status === "A" ? undefined : first);
  }
  for (const f of (await git(root, ["ls-files", "-z", "--others", "--exclude-standard"])).split("\0").filter(Boolean)) files.set(f, undefined);
  return { commit, files, removed };
}

/** Fichiers modifiés à relire, les plus sensibles d'abord. Seule l'interface sans indice de risque est laissée de côté. */
export function toReview(changes: Changes, sources: Map<string, string>, findings: Finding[]): { files: string[]; skipped: string[] } {
  const code = [...changes.files.keys()].filter((f) => CODE.test(f) && sources.has(f));
  const ranked = rankFiles(sources, findings).filter((f) => changes.files.has(f));
  const known = new Set(ranked);
  // Un fichier peut ne plus avoir l'air sensible parce que son contrôle vient d'être supprimé : on le relit.
  const others = code.filter((f) => !known.has(f)).sort();
  return { files: [...ranked, ...others.filter((f) => !isInterface(sources.get(f)!))], skipped: others.filter((f) => isInterface(sources.get(f)!)) };
}

/** Différence de chaque fichier, à partir de deux versions dont les secrets sont déjà masqués. */
export async function patchesOf(root: string, changes: Changes, files: string[], sources: Map<string, string>): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  const temp = await mkdtemp(join(tmpdir(), "rempart-diff-"));
  try {
    const old = join(temp, "old"), sides = join(temp, "cmp");
    await mkdir(old);
    await git(old, ["init", "-q"]); // la recherche de mots de passe liste les fichiers avec Git
    const before = new Map<string, string>();
    for (const file of files) {
      const name = changes.files.get(file);
      if (name === undefined) continue;
      const text = await git(root, ["show", "--no-textconv", `${changes.commit}:./${name}`]);
      if (text.length > MAX_OLD) continue;
      before.set(name, text);
      await mkdir(dirname(join(old, name)), { recursive: true });
      await writeFile(join(old, name), text);
    }
    if (!before.size) return out;
    // Un secret retiré depuis n'apparaît que dans l'ancienne version : elle passe par la même recherche.
    const leaks = await secretsOf(old);
    await mkdir(sides);
    for (const file of files) {
      const name = changes.files.get(file), text = name === undefined ? undefined : before.get(name);
      if (text === undefined) continue;
      await writeFile(join(sides, "avant"), redact(text, leaks.filter((f) => f.file === name).map((f) => f.line ?? 0)));
      await writeFile(join(sides, "apres"), sources.get(file)!);
      const r = await run("git", ["diff", "--no-index", "--no-ext-diff", "--no-color", "-U3", "--", "avant", "apres"], sides);
      const at = r.stdout.indexOf("@@");
      if (at >= 0) out.set(file, r.stdout.slice(at));
    }
    return out;
  } finally { await rm(temp, { recursive: true, force: true }); }
}

/** Numéros, dans la version actuelle, des lignes ajoutées et de celles qui entourent une suppression. */
export function changedLines(patch: string): Set<number> {
  const lines = new Set<number>();
  let at = 0;
  for (const text of patch.split("\n")) {
    const hunk = /^@@ -\S+ \+(\d+)/.exec(text);
    if (hunk) at = Number(hunk[1]);
    else if (text.startsWith("+")) lines.add(at++);
    else if (text.startsWith("-")) { lines.add(at - 1); lines.add(at); }
    else if (text.startsWith(" ")) at++;
  }
  return lines;
}

export const shorten = (patch: string): string => (patch.length <= MAX_PATCH ? patch : `${patch.slice(0, patch.lastIndexOf("\n", MAX_PATCH))}\n[DIFFÉRENCE TRONQUÉE]`);

/** Ne garde que les fichiers modifiés, et dit si la faille touche une ligne modifiée. */
export function onlyChanged(findings: Finding[], changes: Changes, patches: Map<string, string>): Finding[] {
  const lines = new Map([...patches].map(([f, p]) => [f, changedLines(p)]));
  return findings.filter((f) => f.file && changes.files.has(f.file)).map((f) => {
    if (changes.files.get(f.file!) === undefined) return { ...f, changed: true };
    const own = lines.get(f.file!);
    if (!own || f.line === undefined) return f;
    const last = f.line + (f.evidence?.trim().split("\n").length || 1) - 1;
    return { ...f, changed: [...own].some((n) => n >= f.line! && n <= last) };
  });
}
