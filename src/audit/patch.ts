import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { readInside } from "./files.js";
import { run } from "./scanners.js";
import type { Edit, Finding } from "./types.js";

/** Applique les remplacements, ou rend undefined si l'un d'eux est absent, ambigu ou sans effet. */
export function applyEdits(source: string, edits: Edit[]): string | undefined {
  let patched = source;
  for (const e of edits) {
    if (!e.old_text || patched.split(e.old_text).length !== 2) return undefined;
    patched = patched.replace(e.old_text, () => e.new_text);
  }
  return patched === source ? undefined : patched;
}

/** Écrit un .patch par faille, vérifié avec `git apply --check`. Le projet audité n'est jamais modifié. */
export async function writePatches(root: string, out: string, findings: Finding[]): Promise<number> {
  let count = 0;
  for (const f of findings) {
    if (!f.file || !f.edits?.length || f.verdict === "false_positive") continue;
    const source = await readInside(root, f.file);
    if (source === undefined) continue;
    const patched = applyEdits(source, f.edits);
    if (patched === undefined) continue;
    const temp = await mkdtemp(join(tmpdir(), "rempart-patch-"));
    try {
      for (const [side, text] of [["a", source], ["b", patched]] as const) {
        await mkdir(dirname(join(temp, side, f.file)), { recursive: true });
        await writeFile(join(temp, side, f.file), text);
      }
      const diff = await run("git", ["diff", "--no-index", "--no-prefix", "--no-ext-diff", "--no-color", "--", `a/${f.file}`, `b/${f.file}`], temp);
      if (diff.code !== 1) continue;
      await mkdir(join(out, "patches"), { recursive: true });
      const name = `patches/${f.id}.patch`;
      await writeFile(join(out, name), diff.stdout);
      if ((await run("git", ["apply", "--check", join(out, name)], root)).code !== 0) { await rm(join(out, name)); continue; }
      f.patch = name;
      count++;
    } finally { await rm(temp, { recursive: true, force: true }); }
  }
  return count;
}
