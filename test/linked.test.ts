import { expect, test } from "vitest";
import { LinkedIndex, callPattern, linkedNames, routesOf } from "../src/audit/linked.js";
import type { Finding } from "../src/audit/types.js";
import { verify } from "../src/audit/verify.js";

const finding = { id: "IA1", source: "ia", rule: "revue-ia", title: "Rôle non vérifié", severity: "high", file: "src/membres.ts", line: 3, verdict: "confirmed", explanation: "", fix: "", evidence: "x", edits: [] } as Finding;
const api = new Map([["src/membres.ts", `app.get("/membres", lire);\napp.post(\n  "/membres/:id/numero", (req) => relier(req));`]]);
const hub = {
  name: "hub",
  sources: new Map([
    ["src/actions.ts", `import { requireAdmin } from "./droits";\nexport async function changerNumero(id) {\n  await requireAdmin();\n  return post(\`/membres/\${encodeURIComponent(id)}/numero\`);\n}`],
    ["src/droits.ts", `export async function requireAdmin() {\n  if (session.role !== "ADMIN") throw new Error("interdit");\n}`],
    ["src/autre.ts", `export const sans = "aucun rapport";`],
  ]),
};

test("retrouve la route de la faille, préfixes compris", () => {
  expect(routesOf(api.get("src/membres.ts")!, [finding])).toEqual(["/membres/:id/numero"]);
  expect(routesOf(`@Controller("dossiers")\nclass A {\n  @Get(":id/pdf")\n  pdf() {}\n}`, [{ ...finding, line: 4 }])).toEqual(["/dossiers/:id/pdf"]);
  expect(routesOf(`router = APIRouter(prefix="/chef", tags=["x"])\n@router.post("/equipe")\ndef creer(): ...`, [finding])).toEqual(["/chef/equipe"]);
  expect(routesOf("export const x = 1;", [finding])).toEqual([]);
});

test("reconnaît un appel à la même route, pas à une route voisine", () => {
  const p = callPattern("/console/agents/:name/chat")!;
  for (const ok of ["post(`/console/agents/${a.b}/chat`)", `"/console/agents/sam/chat?x=1"`, "`${base}/console/agents/${n}/chat`", `"https://api.exemple.fr/console/agents/sam/chat"`]) expect(ok).toMatch(p);
  for (const no of ["`/console/agents/${a}/chat/historique`", `"/console/agents/chat"`, "`/console/agents/${a}/chat-vocal`"]) expect(no).not.toMatch(p);
  expect(`"/console/health"`).not.toMatch(callPattern("/health")!);
  expect(callPattern("/:id")).toBeUndefined();
});

test("joint l'appel et le contrôle d'accès de l'autre projet", () => {
  const calls = new LinkedIndex(hub).calls(["/membres/:id/numero"], new Set());
  expect(calls.map((c) => c.file)).toEqual(expect.arrayContaining(["[hub]/src/actions.ts", "[hub]/src/droits.ts"]));
  expect(JSON.stringify(calls)).not.toContain("aucun rapport");
});

test("joint les pages parentes et le middleware d'une page Next.js", () => {
  const next = { name: "site", sources: new Map([
    ["web/src/app/(admin)/clients/page.tsx", `export default async function Page() {\n  return fetch("/console/overview");\n}`],
    ["web/src/app/(admin)/layout.tsx", "await requireAdmin();"],
    ["web/src/app/(public)/layout.tsx", "rien"],
    ["web/src/proxy.ts", "export function proxy() {}"],
  ]) };
  const files = new LinkedIndex(next).calls(["/console/overview"], new Set()).map((c) => c.file);
  expect(files).toEqual(expect.arrayContaining(["[site]/web/src/app/(admin)/layout.tsx", "[site]/web/src/proxy.ts"]));
  expect(files).not.toContain("[site]/web/src/app/(public)/layout.tsx");
});

test("montre aussi les autres entrées du projet audité vers la même fonction", async () => {
  const two = new Map([...api, ["src/portail.ts", `portail.post("/moi/numero", (req) => relier(req.body));`]]);
  let seen: any;
  const ask = async (_s: string, payload: unknown, schema: any) => { seen = payload; return schema.parse({ requests: [], results: [] }); };
  await verify(two, [{ ...finding, evidence: "relier(req)" }], ask, undefined, 1, [hub]);
  expect(JSON.stringify(seen.excerpts)).toContain("/moi/numero");
});

test("une preuve prise dans le projet lié est acceptée, seulement s'il est fourni", async () => {
  const sent: { system: string; payload: any }[] = [];
  const ask = async (system: string, payload: unknown, schema: any) => {
    sent.push({ system, payload });
    return schema.parse({ requests: [], results: [{ id: "IA1", status: "latent", severity: "low", attacker: "", reason: "admin exigé", proof_file: "[hub]/src/droits.ts", proof: `if (session.role !== "ADMIN") throw` }] });
  };
  const status = async (...linked: (typeof hub)[]) => (await verify(api, [finding], ask, undefined, 1, linked)).findings[0]!.exploitability;
  expect(await status(hub)).toBe("latent");
  expect(sent[0]!.system).toContain("autre projet");
  expect(await status()).toBe("uncertain");
  expect(sent[1]!.system).not.toContain("autre projet");
  expect(sent[1]!.payload).not.toHaveProperty("calls");
});

test("refuse deux projets liés du même nom", () => {
  expect(linkedNames(["/a/hub", "/a/site"])).toEqual(["hub", "site"]);
  expect(() => linkedNames(["/a/hub", "/b/hub"])).toThrow("même nom");
});
