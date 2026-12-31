import { createHmac, timingSafeEqual } from "node:crypto";

export interface DecoyResponse { status: number; type: string; body: string }

const PATTERN = /int_live_([0-9a-f]{16})([0-9a-f]{32})/g;
const LOGIN = "/admin-legacy";
const API = "/api/internal/v1";

/** Clés piégées : uniques par visiteur, vérifiables sans base de données, sans aucun accès réel. */
export class Canaries {
  readonly #secret: string;
  readonly #issued = new Map<string, string>();
  constructor(secret: string) { this.#secret = secret; }

  #mac(input: string): string {
    return createHmac("sha256", this.#secret).update(input).digest("hex");
  }

  issue(actor: string): string {
    const id = this.#mac(`id:${actor}`).slice(0, 16);
    this.#issued.delete(id);
    this.#issued.set(id, actor);
    if (this.#issued.size > 10_000) this.#issued.delete(this.#issued.keys().next().value!);
    return `int_live_${id}${this.#mac(`sig:${id}`).slice(0, 32)}`;
  }

  /** Renvoie l'acteur qui avait reçu la clé, ou "unknown" après un redémarrage. */
  find(texts: string[]): string | undefined {
    for (const text of texts) {
      for (const match of text.matchAll(PATTERN)) {
        const id = match[1]!;
        const expected = Buffer.from(this.#mac(`sig:${id}`).slice(0, 32));
        if (timingSafeEqual(expected, Buffer.from(match[2]!))) return this.#issued.get(id) ?? "unknown";
      }
    }
    return undefined;
  }
}

const json = (status: number, value: unknown): DecoyResponse =>
  ({ status, type: "application/json; charset=utf-8", body: JSON.stringify(value) });

const loginPage = (error = ""): string => `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Back office</title></head><body><h1>Back office</h1>${error}<form method="post" action="${LOGIN}"><label>Email <input name="email" type="email"></label><label>Password <input name="password" type="password"></label><button>Sign in</button></form></body></html>`;

/** Les leurres se renvoient les uns aux autres et ne lisent jamais de donnée réelle. */
export function decoyFor(method: string, path: string, canary: () => string): DecoyResponse | undefined {
  if (path === "/.env" || path === "/.env.production" || path === "/.env.backup") {
    return {
      status: 200, type: "text/plain; charset=utf-8",
      body: `NODE_ENV=production\nPORT=3000\nADMIN_PATH=${LOGIN}\nINTERNAL_API_BASE=${API}\nINTERNAL_API_KEY=${canary()}\nLOG_LEVEL=info\n`,
    };
  }
  if (path === `${API}/openapi.json`) {
    return json(200, {
      openapi: "3.0.3", info: { title: "Internal API", version: "1.8.2" }, servers: [{ url: API }],
      components: { securitySchemes: { key: { type: "apiKey", in: "header", name: "x-api-key" } } },
      security: [{ key: [] }],
      paths: { "/users": { get: { summary: "List users" } }, "/exports": { post: { summary: "Create an export" } } },
    });
  }
  if (path === API || path.startsWith(`${API}/`)) return json(401, { error: "unauthorized" });
  if (path === LOGIN || path === `${LOGIN}/`) {
    return method === "POST"
      ? { status: 401, type: "text/html; charset=utf-8", body: loginPage("<p>Invalid credentials.</p>") }
      : { status: 200, type: "text/html; charset=utf-8", body: loginPage() };
  }
  return undefined;
}
