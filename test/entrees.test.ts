import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { expect, test } from "vitest";
import { ownRules } from "../src/audit/rules.js";

/** Chaque cas vulnérable a sa version correcte : une règle doit voir l'un et se taire sur l'autre. */
const express = (body: string) => `const app = require("express")();\napp.post("/x", async (req, res) => {\n  ${body}\n});\n`;
const nest = (args: string, body: string) => `@Controller("x")\nexport class C {\n  constructor(private readonly prisma: PrismaService, private readonly ds: DataSource) {}\n  @Patch(":id") async m(${args}) { ${body} }\n}\n`;
const CASES: Array<[file: string, rule: string | undefined, source: string]> = [
  ["react.tsx", "html-non-assaini", `export const B = ({ user }) => <div dangerouslySetInnerHTML={{ __html: user.bio }} />;`],
  ["react-enfant.tsx", "html-non-assaini", `export const B = ({ html }) => <p className="x" dangerouslySetInnerHTML={{ __html: marked(html) }}></p>;`],
  ["react-ok.tsx", undefined, `export const B = ({ user }) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(user.bio) }} />;`],
  ["react-ok2.tsx", undefined, `export function B({ user }) {\n  const propre = sanitizeHtml(user.bio);\n  return <div dangerouslySetInnerHTML={{ __html: propre }} />;\n}`],
  ["react-ok3.tsx", undefined, `const CSS = "body{margin:0}";\nexport const B = ({ d }) => <><style dangerouslySetInnerHTML={{ __html: CSS }} /><script dangerouslySetInnerHTML={{ __html: JSON.stringify(d) }} /></>;`],
  ["dom.js", "html-non-assaini", `const q = new URLSearchParams(location.search).get("q");\ndocument.getElementById("o").innerHTML = "Pour " + q;`],
  ["dom2.js", "html-non-assaini", "el.insertAdjacentHTML('beforeend', `<b>${nom}</b>`);"],
  ["dom-ok.js", undefined, `el.innerHTML = "";\nel.innerHTML = "<b>fixe</b>";\nel.textContent = q;\nel.innerHTML = DOMPurify.sanitize(q);`],
  ["lien.tsx", "lien-utilisateur", `export const L = ({ user }) => <a className="x" href={user.website}>site</a>;`],
  ["lien-ok.tsx", undefined, `export const L = ({ item, user }) => <><a href={item.href}>a</a><a href={urlSure(user.website)}>b</a></>;`],

  ["pg.js", "sql-concatene", express(`res.json(await pool.query("SELECT * FROM users WHERE name = '" + req.body.name + "'"));`)],
  ["pg-variable.js", "sql-concatene", express("const sql = `SELECT * FROM users WHERE name = '${req.body.name}'`;\n  res.json(await pool.query(sql));")],
  ["pg-objet.js", "sql-concatene", express("res.json(await pool.query({ text: `SELECT * FROM t WHERE a = '${req.body.a}'`, values: [] }));")],
  ["pg-ok.js", undefined, express(`res.json(await pool.query("SELECT * FROM users WHERE name = $1", [req.body.name]));`)],
  ["pg-ok2.js", undefined, express("res.json(await pool.query(`SELECT * FROM ${TABLE} WHERE id = ${Number(req.body.id)}`));")],
  ["prisma.ts", "sql-concatene", express("res.json(await prisma.$queryRawUnsafe(`SELECT * FROM \"User\" WHERE name = '${req.body.name}'`));")],
  ["prisma-ok.ts", undefined, express("res.json(await prisma.$queryRaw`SELECT * FROM \"User\" WHERE name = ${String(req.body.name)}`);")],
  ["drizzle-ok.ts", undefined, express("res.json(await db.execute(sql`SELECT * FROM users WHERE name = ${req.body.name}`));")],
  ["typeorm.ts", "sql-concatene", nest(`@Query("n") n: string`, "return this.ds.query(`SELECT * FROM users WHERE name = '${n}'`);")],
  ["typeorm-ok.ts", undefined, nest(`@Query("n") n: string`, "return this.ds.query('SELECT * FROM users WHERE name = $1', [n]);")],
  ["knex.js", "sql-concatene", express("res.json(await knex('t').orderByRaw(`(SELECT a FROM b WHERE c = '${req.body.c}')`));")],
  ["cache-ok.ts", undefined, "export const f = (id) => client.query(`user:${id}`);"],

  ["mongo.js", "filtre-mongo-non-type", express(`res.json(await User.findOne({ email: req.body.email, password: req.body.password }));`)],
  ["mongo-variable.js", "filtre-mongo-non-type", express(`const { email } = req.body;\n  res.json(await User.findOne({ email }));`)],
  ["mongo-ok.js", undefined, express(`const { email } = Login.parse(req.body);\n  res.json(await User.findOne({ email, nom: String(req.body.nom) }));`)],
  ["prisma-filtre-ok.ts", undefined, express(`res.json(await prisma.user.findFirst({ where: { email: req.body.email } }));\n  [1].find((x) => x === req.body.x);`)],

  ["nest-corps.ts", "champs-non-filtres", nest(`@Param("id") id: string, @Body() body: any`, `return this.prisma.user.update({ where: { id }, data: body });`)],
  ["nest-corps-ok.ts", undefined, nest(`@Param("id") id: string, @Body() body: UpdateUserDto`, `return this.prisma.user.update({ where: { id }, data: body });`)],
  ["action.ts", "champs-non-filtres", `"use server";\nexport async function save(form: FormData) {\n  await prisma.user.update({ where: { id: 1 }, data: Object.fromEntries(form) as any });\n}`],
  ["action-ok.ts", undefined, `"use server";\nexport async function save(form: FormData) {\n  const data = Profil.parse(Object.fromEntries(form));\n  await prisma.user.update({ where: { id: 1 }, data });\n}`],
  ["route.ts", "champs-non-filtres", `export async function POST(request: Request) {\n  const body = await request.json();\n  await prisma.post.create({ data: { ...body, auteur: 1 } });\n}`],
  ["route-ok.ts", undefined, `export async function POST(request: Request) {\n  const body = await request.json();\n  await prisma.post.create({ data: { titre: body.titre } });\n}`],
  ["mongoose.js", "champs-non-filtres", express(`res.json(await User.create(req.body));`)],
  ["mongoose-ok.js", undefined, express(`res.json(await User.create({ nom: req.body.nom }));`)],

  ["laravel.php", "sql-concatene-php", `<?php\nRoute::get('/u', function (Request $request) {\n  return DB::select("SELECT * FROM users WHERE name = '" . $request->input('name') . "'");\n});`],
  ["laravel-raw.php", "sql-concatene-php", `<?php\nfunction f(Request $request) { return User::query()->whereRaw("name = '{$request->name}'")->get(); }`],
  ["laravel-ok.php", undefined, `<?php\nfunction f(Request $request) { DB::select('SELECT * FROM users WHERE name = ?', [$request->input('name')]); return User::whereRaw('name = ?', [$request->name])->get(); }`],
  ["echo.php", "html-non-echappe-php", `<?php echo "<p>" . $_GET['n'] . "</p>";`],
  ["echo-ok.php", undefined, `<?php echo "<p>" . htmlspecialchars($_GET['n']) . "</p>"; echo (int) $_GET['p'];`],
  ["bio.blade.php", "html-brut-gabarit", `<div>{!! $user->bio !!}</div>`],
  ["bio-ok.blade.php", undefined, `<div>{{ $user->bio }}{!! clean($user->bio) !!}{!! $liste->links() !!}</div>`],
  ["Bio.svelte", "html-brut-gabarit", `<script>export let bio;</script>\n<div>{@html bio}</div>`],
  ["BioOk.svelte", undefined, `<div>{bio}{@html DOMPurify.sanitize(bio)}</div>`],
  ["vue.ejs", "html-brut-gabarit", `<p><%- user.bio %></p>`],
  ["vue-ok.ejs", undefined, `<%- include("entete") %><p><%= user.bio %></p>`],
  ["page.jsp", "entree-brute-jsp", `<p><%= request.getParameter("n") %></p>`],
  ["page-el.jsp", "entree-brute-jsp", `<input value="\${param.n}">`],
  ["page-sql.jsp", "entree-brute-jsp", `<% rs = st.executeQuery("SELECT * FROM t WHERE n='" + n + "'"); %>`],
  ["page-ok.jsp", undefined, `<c:out value="\${param.n}"/>\n<p>\${fn:escapeXml(param.n)}</p>\n<% ps = c.prepareStatement("SELECT * FROM t WHERE n=?"); %>`],
];

const semgrep = spawnSync("semgrep", ["--version"]).status === 0;
// La CI doit échouer si Semgrep manque, pas sauter le test en silence.
test.skipIf(!semgrep && !process.env.CI)("les règles d'entrées voient chaque cas vulnérable et épargnent sa version correcte", { timeout: 60_000 }, () => {
  const root = mkdtempSync(join(tmpdir(), "rempart-entrees-"));
  try {
    for (const [file, , source] of CASES) { mkdirSync(dirname(join(root, file)), { recursive: true }); writeFileSync(join(root, file), source); }
    const out = JSON.parse(execFileSync("semgrep", ["scan", "--config", ownRules(), "--metrics=off", "--disable-version-check", "--json", "--quiet", "."], { cwd: root, encoding: "utf8" })) as { results: Array<{ path: string; check_id: string }>; errors: unknown[] };
    const seen = (file: string) => [...new Set(out.results.filter((r) => r.path.replace(/^\.\//, "") === file).map((r) => r.check_id.split(".").pop()))];
    expect(Object.fromEntries(CASES.map(([f]) => [f, seen(f)]))).toEqual(Object.fromEntries(CASES.map(([f, rule]) => [f, rule ? [rule] : []])));
  } finally { rmSync(root, { recursive: true, force: true }); }
});
