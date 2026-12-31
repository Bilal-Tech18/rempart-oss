import { lstat, readFile, realpath } from "node:fs/promises";
import { join, relative, sep } from "node:path";

const MAX_BYTES = 200_000;

/** Refuse les liens symboliques et tout ce qui sort du dépôt : un dépôt piégé ne doit pas faire lire ~/.ssh. */
export async function readInside(root: string, file: string): Promise<string | undefined> {
  try {
    const base = await realpath(root);
    const full = join(base, file);
    if (relative(base, await realpath(full)).split(sep)[0] === ".." || (await realpath(full)) !== full) return undefined;
    const stat = await lstat(full);
    if (!stat.isFile() || stat.size > MAX_BYTES) return undefined;
    return await readFile(full, "utf8");
  } catch { return undefined; }
}
