import { expect, test } from "vitest";
import { digest, loadCases } from "../bench/cases.js";
import { judge } from "../bench/judge.js";
import { caseFrom } from "../bench/label.js";
import { compare, passed, type CheckResult, type Report } from "../bench/score.js";
import type { Ask } from "../src/audit/engines.js";
import type { Finding } from "../src/audit/types.js";

const finding = (id: string, verdict: Finding["verdict"]): Finding => ({ id, source: "ia", rule: "", title: "Filtre écrasé par clientId", severity: "high", file: "a.ts", verdict, explanation: "e", fix: "" });
const says = (...matches: string[]): Ask => async (_s, _p, z) => z.parse({ matches, reason: "" });
const check = (id: string, stages: CheckResult["stages"], over: Partial<CheckResult> = {}): CheckResult => ({ id, set: "travail", ref: "a".repeat(40), expect: "found", stages, errors: 0, selected: true, ...over });
const report = (checks: CheckResult[], over: Partial<Report> = {}): Report => ({ at: "", digest: "d", model: "m", engine: "claude", repeat: 3, checks, ...over });
const oui = ["trouvée", "trouvée", "trouvée"] as const, non = ["absente", "absente", "écartée"] as const;

test("les cas livrés sont valides, avec une réserve, et l'empreinte est stable", () => {
  const cases = loadCases();
  expect(cases.filter((c) => c.set === "reserve").length).toBeGreaterThanOrEqual(5);
  expect(digest()).toBe(digest());
});

test("le juge distingue trouvée, écartée et absente, sans voir le verdict de l'outil", async () => {
  let seen = "";
  const spy: Ask = async (_s, p, z) => { seen = JSON.stringify(p); return z.parse({ matches: ["IA1"], reason: "" }); };
  expect((await judge("f", [finding("IA1", "confirmed")], spy)).stage).toBe("trouvée");
  expect(seen).not.toContain("confirmed");
  expect((await judge("f", [finding("IA1", "false_positive")], says("IA1"))).stage).toBe("écartée");
  expect((await judge("f", [finding("IA1", "confirmed")], says())).stage).toBe("absente");
  expect((await judge("f", [finding("IA1", "confirmed")], says("INVENTÉ"))).stage).toBe("absente");
  expect((await judge("f", [], async () => { throw new Error("appel inutile"); })).stage).toBe("absente");
});

test("se taire est réussi quand la faille est absente ou écartée", () => {
  expect((["trouvée", "écartée", "absente"] as const).map((s) => passed({ expect: "silent" }, s))).toEqual([false, true, true]);
  expect((["trouvée", "écartée", "absente"] as const).map((s) => passed({ expect: "found" }, s))).toEqual([true, false, false]);
});

test("accepte deux gains nets, reste indécis sur un seul", () => {
  const before = report([check("a", [...non]), check("b", [...non]), check("c", [...oui])]);
  expect(compare(before, report([check("a", [...oui]), check("b", [...oui]), check("c", [...oui])])).decision).toBe("accepter");
  expect(compare(before, report([check("a", [...oui]), check("b", [...non]), check("c", [...oui])])).decision).toBe("indécis");
});

test("refuse toute faille perdue, même compensée, et tout recul sur la réserve sans nommer le cas", () => {
  const before = report([check("a", [...non]), check("b", [...non]), check("c", [...non]), check("d", [...oui])]);
  expect(compare(before, report([check("a", [...oui]), check("b", [...oui]), check("c", [...oui]), check("d", [...non])])).decision).toBe("refuser");
  expect(compare(before, report([check("a", [...oui]), check("b", [...oui]), check("c", [...oui]), check("d", [...oui], { selected: false })])).decision).toBe("refuser");
  const silent = { set: "reserve", expect: "silent" } as const;
  const r = compare(report([check("a", [...non]), check("secret", [...non], silent)]), report([check("a", [...oui]), check("secret", [...oui], silent)]));
  expect(r.decision).toBe("refuser");
  expect(r.why.join()).not.toContain("secret");
});

test("une variation d'une répétition sur trois n'est pas un progrès", () => {
  const before = report([check("a", ["trouvée", "absente", "absente"])]);
  expect(compare(before, report([check("a", ["absente", "absente", "absente"])])).why).toEqual(["bilan : travail 0, réserve 0"]);
});

test("ne compare pas des mesures différentes, trop courtes ou en échec", () => {
  const ok = report([check("a", [...oui])]);
  for (const other of [report(ok.checks, { digest: "x" }), report(ok.checks, { model: "x" }), report(ok.checks, { repeat: 1 }), report([]), report([check("a", [...oui], { errors: 1 })])]) {
    expect(compare(ok, other).decision).toBe("invalide");
  }
});

test("une alerte étiquetée devient un cas, et un chemin qui sort du dépôt est refusé", () => {
  const o = { id: "x", repo: "a/b", ref: "a".repeat(40) };
  expect(caseFrom(finding("IA1", "confirmed"), "fausse", o).checks).toEqual([{ ref: o.ref, expect: "silent" }]);
  expect(caseFrom(finding("IA1", "confirmed"), "vraie", { ...o, fixed: "b".repeat(40) }).checks.map((c) => c.expect)).toEqual(["found", "silent"]);
  expect(() => caseFrom(finding("IA1", "confirmed"), "peut-être", o)).toThrow();
  expect(() => caseFrom({ ...finding("IA1", "confirmed"), file: "../secret.ts" }, "vraie", o)).toThrow();
});

test("choisir le fichier d'une faille que l'IA voit est un gain, sinon non", () => {
  const before = report([check("a", [...oui], { selected: false }), check("b", [...oui], { selected: false }), check("c", [...non], { selected: false })]);
  const after = report([check("a", [...oui]), check("b", [...oui]), check("c", [...non])]);
  expect(compare(before, after)).toMatchObject({ decision: "accepter", why: [expect.anything(), expect.anything(), "bilan : travail 2, réserve 0"] });
});
