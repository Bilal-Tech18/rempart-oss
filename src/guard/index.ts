import { randomBytes } from "node:crypto";
import type { ServerResponse } from "node:http";
import { isIPv6 } from "node:net";
import { Canaries, decoyFor } from "./decoys.js";
import { Engine } from "./engine.js";
import { routeOf } from "./routes.js";
import { collectText, findAttack } from "./payloads.js";
import type { GuardEvent, GuardOptions, GuardRequest, Level, Signal } from "./types.js";

export type * from "./types.js";

const TOOL_AGENTS = /\b(?:artex(?:-enrich)?|norma|sqlmap|nuclei|nikto|gobuster|ffuf)\//i;
const MAX_DELAYED = 50;

/** Un attaquant IPv6 dispose de tout un /64 : on regroupe à ce niveau. */
export function normalizeIp(ip: string): string {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (mapped) return mapped[1]!;
  const bare = ip.split("%")[0]!;
  if (!isIPv6(bare)) return ip;
  const [head = "", tail] = bare.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right];
  return `${groups.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(":")}::/64`;
}

export function createGuard(options: GuardOptions = {}) {
  if (options.secret !== undefined && options.secret.length < 32) throw new Error("rempart: secret doit faire au moins 32 caractères");
  const mode = options.mode ?? "monitor";
  const slowMs = options.slowMs ?? 2_000;
  const ignore = options.ignorePaths ?? [];
  const thresholds = options.thresholds ?? { alert: 25, slow: 60, block: 100 };
  if (!(0 < thresholds.alert && thresholds.alert <= thresholds.slow && thresholds.slow <= thresholds.block)) {
    throw new Error("rempart: les seuils doivent être croissants");
  }
  const now = options.now ?? Date.now;
  const canaries = new Canaries(options.secret ?? randomBytes(32).toString("hex"));
  const engine = new Engine({
    thresholds, now, blockMs: options.blockMs ?? 15 * 60_000,
    maxBlocks: options.maxBlocks ?? 100, maxActors: options.maxActors ?? 10_000,
  });
  const onEvent = options.onEvent ?? ((e: GuardEvent) => console.log(JSON.stringify({ rempart: e })));
  let delayed = 0;

  const emit = (event: Omit<GuardEvent, "at" | "mode">): void => {
    // Une alerte en panne ne doit jamais faire tomber l'application.
    try { onEvent({ at: new Date(now()).toISOString(), mode, ...event }); } catch { /* ignoré */ }
  };

  function middleware(req: GuardRequest, res: ServerResponse, next: (error?: unknown) => void): void {
    const url = req.originalUrl ?? req.url ?? "/";
    const cut = url.indexOf("?");
    const path = cut < 0 ? url : url.slice(0, cut);
    if (ignore.some((p) => path === p || path.startsWith(p.endsWith("/") ? p : `${p}/`))) return next();

    const method = req.method ?? "GET";
    const account = options.identify?.(req);
    const actor = account ? `account:${account}` : `ip:${normalizeIp(req.ip ?? req.socket.remoteAddress ?? "unknown")}`;
    const deny = (): void => {
      res.statusCode = 403;
      res.setHeader("content-type", "application/json; charset=utf-8");
      res.setHeader("cache-control", "no-store");
      res.end('{"error":"forbidden"}');
    };
    if (mode === "enforce" && engine.isBlocked(actor)) return deny();

    // Un site tiers peut faire envoyer ces requêtes par le navigateur d'un innocent : elles pèsent moins et
    // ne bloquent jamais l'acteur. Un attaquant peut forger cet en-tête, il est alors seulement ralenti.
    const foreign = req.headers["sec-fetch-site"] === "cross-site";

    const report = (signals: Signal[]): Level => {
      if (!signals.length) {
        // Score de blocage sans blocage actif : le plafond a été atteint, on se limite à ralentir.
        const level = engine.current(actor);
        return level === "block" ? "slow" : level;
      }
      const { score, level } = engine.add(actor, signals, foreign);
      emit({ type: "signal", actor, method, path, signals, score, level });
      if (level === "block" && mode === "enforce") {
        const done = engine.block(actor);
        emit({ type: done ? "blocked" : "block-skipped", actor, method, path, signals, score, level });
        if (!done) return "slow";
      }
      return level;
    };

    const texts = [url, ...collectText(req.body)];
    const credentials = [req.headers.authorization, req.headers["x-api-key"], req.headers.cookie].flat()
      .filter((v): v is string => typeof v === "string");
    const signals: Signal[] = [];

    const attack = findAttack(texts);
    if (attack) signals.push({ kind: "attack-payload", score: 25, detail: attack });
    signals.push(...engine.observe(actor, path, attack));
    const { route, id } = routeOf(url);
    // Attaque répartie sur plusieurs IP : chacune reste sous le seuil, mais ensemble elles visent la même route.
    // Seules les requêtes qui portent une charge sont refusées, jamais les visiteurs normaux de la route.
    const campaign = attack ? engine.campaign(route, actor, !foreign) : undefined;
    if (campaign?.active) signals.push({ kind: "campaign", score: 0, detail: `attaque répartie sur ${route}` });
    if (campaign?.started) emit({ type: "campaign", actor, method, path, signals: [...signals], score: 0, level: "alert" });
    if (id) {
      const many = engine.observeId(actor, route, id, false);
      if (many) signals.push(many);
    }
    if (TOOL_AGENTS.test(req.headers["user-agent"] ?? "")) {
      signals.push({ kind: "tool-user-agent", score: 25, detail: "outil offensif déclaré" });
    }
    const decoy = options.decoys === false ? undefined : decoyFor(method, path, () => canaries.issue(actor));
    if (decoy) signals.push({ kind: "decoy-hit", score: 40, detail: path });

    const leakedTo = canaries.find([...texts, ...credentials]);
    if (leakedTo) signals.push({ kind: "canary-used", score: 100, detail: `clé remise à ${leakedTo}` });

    if (foreign) for (const s of signals) s.score *= 0.25;

    const level = report(signals);
    // Une clé piégée n'a aucun usage légitime : la requête est refusée, même si l'acteur n'est pas bloqué.
    if (mode === "enforce" && (level === "block" || leakedTo || campaign?.active)) return deny();

    const proceed = (): void => {
      if (decoy) {
        res.statusCode = decoy.status;
        res.setHeader("content-type", decoy.type);
        // Indispensable : un CDN ne doit pas partager une clé piégée entre visiteurs.
        res.setHeader("cache-control", "no-store");
        res.end(method === "HEAD" ? undefined : decoy.body);
        return;
      }
      res.once("finish", () => {
        if (res.statusCode < 400 || res.statusCode >= 500) return;
        const denied = id && [401, 403, 404].includes(res.statusCode) ? engine.observeId(actor, route, id, true) : undefined;
        const found = [engine.recordError(actor, foreign), denied].filter((s) => s !== undefined);
        if (found.length) report(found.map((s) => (foreign ? { ...s, score: s.score * 0.25 } : s)));
      });
      next();
    };

    if (mode === "enforce" && level === "slow" && delayed < MAX_DELAYED) {
      delayed++;
      setTimeout(() => { delayed--; if (!res.destroyed) proceed(); }, slowMs);
      return;
    }
    proceed();
  }

  return {
    middleware,
    unblock: (actor: string) => engine.unblock(actor),
    blocked: () => engine.blocked(),
  };
}

export type Guard = ReturnType<typeof createGuard>;

interface NestExpressApp {
  use(...args: any[]): unknown;
  useBodyParser(type: any, options?: any): unknown;
}

/**
 * Installe la protection dans une application NestJS (adaptateur Express).
 * À appeler avant `listen()`. Les parsers sont enregistrés d'abord, sinon le corps
 * des requêtes ne serait pas analysé. Passer `parsers: false` si vous gérez les vôtres.
 */
export function installNest(app: NestExpressApp, guard: Guard, options: { parsers?: boolean } = {}): void {
  if (options.parsers !== false) {
    app.useBodyParser("json");
    app.useBodyParser("urlencoded", { extended: true });
  }
  app.use(guard.middleware);
}
