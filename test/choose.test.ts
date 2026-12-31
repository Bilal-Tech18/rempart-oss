import { expect, test } from "vitest";
import { chooseFiles } from "../src/audit/choose.js";
import type { Ask } from "../src/audit/engines.js";
import { rank, rankFiles } from "../src/audit/select.js";

const src = (n: number) => new Map(Array.from({ length: n }, (_, i) => [`src/f${i}.ts`, "x"] as [string, string]));
const answer = (files: string[]): Ask => (async () => ({ files })) as unknown as Ask;

test("sous la limite, aucun appel", async () => {
  const never = (() => { throw new Error("appel inutile"); }) as unknown as Ask;
  expect(await chooseFiles(src(5), ["src/f1.ts"], 10, never)).toEqual({ files: ["src/f1.ts"], chosen: 0 });
});

test("au-delà, l'IA ne prend que sa part, parmi des fichiers réels, et ne retire rien de la tête", async () => {
  const sources = src(30), ranked = [...sources.keys()].slice(0, 12);
  const { files, chosen } = await chooseFiles(sources, ranked, 10, answer(["../../etc/passwd", "src/f0.ts", "src/f20.ts", "src/f20.ts", ...[21, 22, 23, 24, 25].map((n) => `src/f${n}.ts`)]));
  expect(chosen).toBe(2);
  expect(files.slice(0, 10)).toEqual([...ranked.slice(0, 8), "src/f20.ts", "src/f21.ts"]);
  expect(new Set(files).size).toBe(files.length);
  expect(files).toEqual(expect.arrayContaining(ranked));
});

test("laisse leur place aux fichiers à indices forts", async () => {
  const sources = src(60), ranked = [...sources.keys()].slice(0, 30), picks = answer([...sources.keys()].slice(30));
  expect((await chooseFiles(sources, ranked, 20, picks, 17)).chosen).toBe(3);
  expect((await chooseFiles(sources, ranked, 20, picks, 20)).chosen).toBe(2);
  expect((await chooseFiles(sources, ranked, 20, picks, 4)).chosen).toBe(4);
});

test("vues Python et fichiers au nom parlant sont classés, les faibles à part", () => {
  const sources = new Map([
    ["app/views/notes.py", "class NoteList(LoginRequiredMixin, ListView):\n    model = Note\n"],
    ["lib/token.js", "module.exports = (a) => a;\n"],
    ["lib/couleurs.js", "module.exports = 1;\n"],
    ["app/migrations/auth_token.py", "x = 1\n"],
  ]);
  expect(rank(sources, [])).toEqual([{ file: "app/views/notes.py", weak: false }, { file: "lib/token.js", weak: true }]);
  expect(rankFiles(sources, [])).toHaveLength(2);
});
