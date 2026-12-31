import { expect, test } from "vitest";
import { ContextIndex } from "../src/audit/context.js";
import { dropRootTwins, mergeDuplicates } from "../src/audit/merge.js";
import { isSecret, passwordLines } from "../src/audit/passwords.js";
import { technicalReport } from "../src/audit/report.js";
import type { Finding } from "../src/audit/types.js";

const finding = (id: string, over: Partial<Finding> = {}): Finding => ({
  id, source: "ia", rule: "ia", title: `t${id}`, severity: "medium", file: `${id}.ts`, line: 1, verdict: "confirmed", explanation: "", fix: "", ...over,
});
const asks = (groups: string[][]) => (async () => ({ groups })) as never;

test("repère les mots de passe que gitleaks rate", () => {
  for (const code of [
    `rawPassword: process.env.SEED_ADMIN_PASSWORD ?? 'Soleil-Bleu-2031!',`,
    `const password = await bcrypt.hash('soleil42', 12);`,
    `SEED_PASSWORD = "Soleil2031!abc"`,
    `os.getenv("ADMIN_PASSWORD", "Soleil2031!")`,
  ]) expect(passwordLines(code, false), code).toEqual([1]);
  expect(passwordLines(`const p =\n  process.env.X_PASSWORD ??\n  'Soleil-Bleu-2031!';`, false)).toEqual([3]);
  expect(passwordLines("| Rôle | Email | Mot de passe |\n|---|---|---|\n| Admin | a@test.fr | Soleil-Bleu-2031! |\n\nautre", true)).toEqual([3]);
  expect(passwordLines("Mot de passe admin : `Soleil2031!`", true)).toEqual([1]);
});

test("ne prend pas un libellé, une variable ou un algorithme pour un mot de passe", () => {
  for (const code of [
    `@ApiProperty({ example: 'MotDePasse123!' }) password: string;`, `password: 'Mot de passe requis (8 caractères)'`, `const password = process.env.DB_PASSWORD_V2;`, `password: "change-me-123"`,
    `<input type="password" id="password-field-2" />`, `createHash("sha256").update(password, "utf8")`, `key: 'SMTP_PASSWORD_2'`,
    `href="/auth/reset-password/v2"`, `const url = "postgres://user:\${PASSWORD}@db1/x"`,
  ]) expect(passwordLines(code, false), code).toEqual([]);
  expect(passwordLines("DATABASE_URL=postgres://agent:<mot de passe>@<ip>:5432/base?sslmode=require", true)).toEqual([]);
  expect(passwordLines("## Mot de passe\nVoir l'étape 2 du guide.", true)).toEqual([]);
  expect(passwordLines(`password = "${"a1".repeat(200_000)}"`, false)).toEqual([]);
});

test("masque ces lignes comme celles de gitleaks", () => {
  expect(isSecret({ source: "rempart", rule: "mot-de-passe-en-clair" })).toBe(true);
  expect(isSecret({ source: "semgrep", rule: "x" })).toBe(false);
});

test("réunit les doublons sans perdre d'emplacement, en gardant le plus grave", async () => {
  const { findings, coverage } = await mergeDuplicates([finding("a"), finding("b", { severity: "high" }), finding("c")], asks([["a", "b"]]));
  expect(findings.map((f) => f.id)).toEqual(["b", "c"]);
  expect(technicalReport("p", "d", findings, [])).toMatch(/Aussi vue \(a\) : ta, a.ts:1/);
  expect(coverage.detail).toBe("1 regroupé(s)");
});

test("une réponse erronée ou un échec ne supprime aucune faille", async () => {
  const list = [finding("a"), finding("b"), finding("r", { verdict: "false_positive" }), finding("s", { source: "semgrep" })];
  for (const groups of [[["a", "inconnu"]], [["a", "a"]], [["a", "r"]], [["b", "s"]]])
    expect((await mergeDuplicates(list, asks(groups))).findings).toHaveLength(4);
  const failed = await mergeDuplicates(list, (async () => { throw new Error("quota"); }) as never);
  expect(failed.findings).toEqual(list);
  expect(failed.coverage.status).toBe("failed");
  // Un même id dans deux groupes n'est retiré qu'une fois.
  const twice = (await mergeDuplicates([finding("a"), finding("b"), finding("c")], asks([["a", "b"], ["b", "c"]]))).findings;
  expect(twice.map((f) => f.id)).toEqual(["a", "c"]);
});

test("un conteneur root n'est signalé qu'une fois, sauf si Trivy ne l'a pas vu", () => {
  const semgrep = (file: string): Finding => finding(file, { source: "semgrep", rule: "dockerfile.security.missing-user", file });
  const out = dropRootTwins([semgrep("a/Dockerfile"), semgrep("b/Dockerfile"), finding("t", { source: "trivy", rule: "DS-0002", file: "a/Dockerfile" })]);
  expect(out.map((f) => f.id)).toEqual(["b/Dockerfile", "t"]);
});

test("joint la stratégie JWT de la même application, que rien n'importe", () => {
  const strategy = "export class JwtStrategy extends PassportStrategy(Strategy) {}";
  const files = new ContextIndex(new Map([
    ["apps/api/src/auth.service.ts", "@Injectable() export class A {}"], ["apps/api/src/jwt.strategy.ts", strategy],
    ["apps/autre/src/jwt.strategy.ts", strategy], ["apps/api/src/util.ts", "export const x = 1;"],
  ]));
  expect(files.for("apps/api/src/auth.service.ts").map((c) => c.file)).toEqual(["apps/api/src/jwt.strategy.ts"]);
  expect(files.for("apps/api/src/util.ts")).toEqual([]);
});

test("un gros service garde la méthode appelée, même à la fin du fichier", () => {
  const filler = Array.from({ length: 900 }, (_, i) => `  autre${i}() { return ${i}; }`).join("\n");
  const service = `export class S {\n${filler}\n  async markRead(id: string) {\n    assertParticipant(id);\n  }\n}`;
  const [ctx] = new ContextIndex(new Map([["a/g.ts", `import { S } from "./s.js";\ns.markRead(id);`], ["a/s.ts", service]])).for("a/g.ts");
  expect(ctx!.source).toContain("assertParticipant(id);");
  expect(ctx!.source).toContain("[… PARTIE NON FOURNIE …]");
  expect(ctx!.source.length).toBeLessThan(16_200);
});
