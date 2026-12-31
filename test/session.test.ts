import { mkdtemp, readdir, rm, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, onTestFinished, test } from "vitest";
import { z } from "zod";
import { claudeCodeAsk, type Ask } from "../src/audit/engines.js";
import { openSession, resumeDir } from "../src/audit/session.js";
import { timelinePage, Trace } from "../src/audit/trace.js";

const schema = z.object({ ok: z.boolean() });
/** Dossier temporaire propre au test : seul ce chemin, tout juste créé, est effacé. */
async function tempDir(): Promise<string> {
  const created = await mkdtemp(join(tmpdir(), "rempart-session-"));
  onTestFinished(() => rm(created, { recursive: true, force: true }));
  return created;
}
const open = (dir: string, ask: Ask, trace = new Trace()) => openSession(ask, "claude", dir, trace, [1, 1]);
const script = (...steps: Array<true | string>) => {
  let calls = 0;
  const ask = (async (_s: string, _p: unknown, _z: unknown, meter?: (u: { input: number; output: number; cost: number }) => void) => {
    const step = steps[Math.min(calls++, steps.length - 1)];
    meter?.({ input: 10, output: 1, cost: 0.5 });
    if (step !== true) throw new Error(step);
    return { ok: true };
  }) as Ask;
  return { ask, calls: () => calls };
};

test("après une interruption, seules les questions sans réponse sont reposées", async () => {
  const dir = await tempDir();
  const a = await open(dir, script(true, "coupure").ask);
  await a.ask("s", { file: "a.ts", source: "1" }, schema);
  await expect(a.ask("s", { file: "b.ts" }, schema)).rejects.toThrow("coupure");
  await a.close(false);

  const second = script(true), trace = new Trace();
  const b = await open(dir, second.ask, trace);
  await b.ask("s", { file: "a.ts", source: "1" }, schema);
  expect(second.calls()).toBe(0);
  expect(trace.spans[0]).toMatchObject({ cached: true, label: "a.ts" });
  await b.ask("s", { file: "b.ts" }, schema);
  await b.ask("s", { file: "a.ts", source: "modifié" }, schema);
  await b.ask("autre consigne", { file: "a.ts", source: "1" }, schema);
  expect(second.calls()).toBe(3);
  await b.close(true);
  await expect(readdir(dir)).rejects.toThrow();
});

test("réessaie un échec passager, et compte tous les tokens", async () => {
  const s = script("panne", "panne", true), trace = new Trace();
  expect(await (await open(await tempDir(), s.ask, trace)).ask("s", {}, schema)).toEqual({ ok: true });
  expect(trace.spans[0]).toMatchObject({ tries: 3, usage: { input: 30, cost: 1.5 } });
  const ko = script("panne");
  await expect((await open(await tempDir(), ko.ask)).ask("s", { file: "x" }, schema)).rejects.toThrow("panne");
  expect(ko.calls()).toBe(3);
});

test("une limite atteinte arrête tout de suite les appels suivants", async () => {
  const s = script("You've hit your session limit"), session = await open(await tempDir(), s.ask);
  await expect(session.ask("s", { file: "a" }, schema)).rejects.toThrow("limit");
  await expect(session.ask("s", { file: "b" }, schema)).rejects.toThrow("limit");
  expect(s.calls()).toBe(1);
});

test("claude : le message de limite est lu dans le JSON même si la commande échoue", async () => {
  const stdout = JSON.stringify({ is_error: true, result: "You've hit your weekly limit", usage: { input_tokens: 2, cache_creation_input_tokens: 5, output_tokens: 1 }, filler: "x".repeat(400) });
  let input = 0;
  await expect(claudeCodeAsk(async () => ({ code: 1, stdout, stderr: "", missing: false }))("s", {}, schema, (u) => { input = u.input; })).rejects.toThrow("weekly limit");
  expect(input).toBe(7);
});

test("une réponse abîmée est ignorée, une vieille reprise est effacée", async () => {
  const dir = await tempDir();
  await (await open(dir, script(true).ask)).ask("s", {}, schema);
  const [file] = await readdir(dir);
  await writeFile(join(dir, file!), "{");
  const s = script(true);
  await (await open(dir, s.ask)).ask("s", {}, schema);
  expect(s.calls()).toBe(1);
  const old = new Date(Date.now() - 8 * 24 * 3600_000);
  await utimes(dir, old, old);
  await open(dir, s.ask);
  expect(await readdir(dir)).toEqual([]);
});

test("les réponses gardées sont hors du dépôt audité", () => {
  expect(resumeDir("/projet", { XDG_CACHE_HOME: "/c" })).toMatch(/^\/c\/rempart\/[0-9a-f]{16}$/);
  expect(resumeDir("/projet", {})).not.toContain("projet");
});

test("la frise échappe les noms du dépôt et montre les échecs", async () => {
  const trace = new Trace();
  await trace.span("semgrep", async () => 1);
  trace.phase = "Relecture";
  await trace.span(`<script>alert(1)</script>".ts`, async (s) => { s.usage = { input: 12_000, output: 5, cost: 0.2 }; throw new Error("<img>"); }).catch(() => {});
  const page = timelinePage("p<", "2026-12-28", trace);
  expect(page).not.toMatch(/<script|<img/);
  expect(page).toContain("12 k lus · 5 écrits · échec");
  expect(page).toContain("0,20 $");
  expect(trace.summary()).toMatch(/^Scanners .* s, Relecture .* s$/);
});
