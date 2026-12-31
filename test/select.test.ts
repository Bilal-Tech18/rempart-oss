import { expect, test } from "vitest";
import { mostSensitive, rankFiles } from "../src/audit/select.js";
import type { Finding } from "../src/audit/types.js";

const rank = (files: Record<string, string>, findings: Finding[] = []) => rankFiles(new Map(Object.entries(files)), findings);

test("relit les services, le chiffrement et les filtres, pas seulement les routes", () => {
  const files = rank({
    "src/route.ts": `import { liste } from "./service.js";\napp.get("/x", liste);`,
    "src/ecrit.ts": `app.post("/x", f);`,
    "src/service.ts": `export const liste = (clientId) => db.ticket.findMany({ where: { clientId } });`,
    "src/coffre.ts": `export function decryptSecret(s) { return createDecipheriv("aes-256-gcm", k, iv); }`,
    "src/couleurs.ts": `export const rouge = "#f00";`,
  });
  expect(files.slice(0, 2)).toEqual(["src/ecrit.ts", "src/route.ts"]);
  expect(files).toContain("src/service.ts");
  expect(files).toContain("src/coffre.ts");
  expect(files).not.toContain("src/couleurs.ts");
});

test("à risque égal, le code appelé par une route passe avant", () => {
  const same = `export const f = (role, userId) => db.user.findMany({ where: { userId } });`;
  expect(rank({ "a-isole.ts": same, "z-appele.ts": same, "route.ts": `import { f } from "./z-appele.js";\napp.get("/", f);` }))
    .toEqual(["route.ts", "z-appele.ts", "a-isole.ts"]);
});

test("ignore l'interface du navigateur et un simple identifiant, sauf alerte de Semgrep", () => {
  const files = { "ui.tsx": `"use client";\nfetch("/api"); const role = userId; const x = new URL(u);`, "type.ts": `type A = { userId: string }` };
  expect(rank(files)).toEqual(["type.ts"]); // indice faible : seulement s'il reste de la place
  expect(rank(files, [{ id: "R1", source: "semgrep", file: "ui.tsx" } as Finding])).toEqual(["ui.tsx", "type.ts"]);
});

test("un fichier piégé ne ralentit pas la sélection", () => {
  const start = performance.now();
  rank({ "a.ts": `function${" ".repeat(100_000)}x`, "b.ts": "async ".repeat(20_000), "c.ts": `db.${"a".repeat(100_000)}`, "d.ts": `export ${" ".repeat(100_000)}` });
  expect(performance.now() - start).toBeLessThan(500);
});

test("relit deux fois les fichiers qui cumulent le plus de risques, dans la limite donnée", () => {
  const sources = new Map([
    ["simple.ts", `app.get("/", f);`],
    ["coffre.ts", `export function decryptSecret(s, role) { return createDecipheriv("a", k, iv); }`],
    ["ecrit.ts", `app.post("/", (userId) => db.user.findMany({ where: { userId } }));`],
  ]);
  expect([...mostSensitive([...sources.keys()], sources)]).toEqual(["coffre.ts", "ecrit.ts"]);
  expect([...mostSensitive([...sources.keys()], sources, 1)]).toEqual(["coffre.ts"]);
});

test("relit les gabarits et les composants qui affichent du HTML brut, pas les autres composants", () => {
  const files = rank({
    "Client.tsx": `"use client";\nexport const B = ({ h }) => <p dangerouslySetInnerHTML={{ __html: h }} />;`,
    "Bio.vue": `<template><p v-html="bio"></p></template>`,
    "Bio.svelte": `<script>export let bio;</script>\n{@html bio}`,
    "page.jsp": `<p><%= request.getParameter("n") %></p>`,
    "Users.java": `@RestController class U { @GetMapping("/u") List u() {} }`,
    "web.php": `Route::post('/u', fn () => 1);`,
    "Calme.vue": `<script setup>\nconst r = await fetch("/api"); const role = userId;\n</script>\n<template><p>{{ r }}</p></template>`,
    "Calme.tsx": `"use client";\nfetch("/api"); const role = userId;`,
  });
  expect([...files].sort()).toEqual(["Bio.svelte", "Bio.vue", "Client.tsx", "Users.java", "page.jsp", "web.php"]);
});
