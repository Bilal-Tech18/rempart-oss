import type { Level, Signal } from "./types.js";

const WINDOW_MS = 60_000;
/** Fenêtre longue : une énumération discrète et une attaque répartie sur plusieurs IP prennent leur temps. */
const LONG_MS = 10 * 60_000;
const MANY_IDS = 30, MANY_DENIED = 10, CAMPAIGN_ACTORS = 8, MAX_ROUTES = 20, MAX_CAMPAIGNS = 500;
const HALF_LIFE_MS = 10 * 60_000;

interface Actor {
  /** Score total, et part venue de requêtes que l'acteur a faites lui-même : elle seule peut bloquer. */
  score: number; own: number; updated: number; windowStart: number;
  routes: Map<string, { start: number; ids: Set<string>; denied: Set<string>; fired: Set<string> }>;
  paths: Set<string>; errors: number; foreignErrors: number; attacks: Map<string, number>; fired: Set<string>;
}

export interface EngineConfig {
  thresholds: { alert: number; slow: number; block: number };
  blockMs: number; maxBlocks: number; maxActors: number; now: () => number;
}

/** État en mémoire, borné. Un score décroît de moitié toutes les dix minutes. */
export class Engine {
  readonly #actors = new Map<string, Actor>();
  readonly #blocks = new Map<string, number>();
  readonly #campaigns = new Map<string, { start: number; actors: Set<string>; until: number }>();
  readonly #config: EngineConfig;
  constructor(config: EngineConfig) { this.#config = config; }

  #actor(key: string): Actor {
    const now = this.#config.now();
    let a = this.#actors.get(key);
    if (a) this.#actors.delete(key);
    else a = { score: 0, own: 0, updated: now, windowStart: now, routes: new Map(), paths: new Set(), errors: 0, foreignErrors: 0, attacks: new Map(), fired: new Set() };
    this.#actors.set(key, a);
    if (this.#actors.size > this.#config.maxActors) this.#actors.delete(this.#actors.keys().next().value!);
    if (now - a.windowStart >= WINDOW_MS) {
      a.windowStart = now; a.paths.clear(); a.errors = 0; a.foreignErrors = 0; a.attacks.clear(); a.fired.clear();
    }
    const decay = 0.5 ** ((now - a.updated) / HALF_LIFE_MS);
    a.score *= decay;
    a.own *= decay;
    a.updated = now;
    return a;
  }

  /** Déduit les signaux de comportement d'une requête. */
  observe(key: string, path: string, attack?: string): Signal[] {
    const a = this.#actor(key);
    const out: Signal[] = [];
    if (a.paths.size < 200) a.paths.add(path);
    if (a.paths.size >= 60 && !a.fired.has("sweep")) {
      a.fired.add("sweep");
      out.push({ kind: "path-sweep", score: 30, detail: "60 chemins distincts en une minute" });
    }
    if (attack) {
      const count = (a.attacks.get(path) ?? 0) + 1;
      if (a.attacks.size < 200 || a.attacks.has(path)) a.attacks.set(path, count);
      if (count === 3) out.push({ kind: "payload-mutation", score: 30, detail: "3 charges suspectes sur la même route" });
    }
    return out;
  }

  /** Beaucoup d'identifiants différents sur une même route. Signale, sans jamais suffire à bloquer : un catalogue se parcourt aussi. */
  observeId(key: string, route: string, id: string, denied: boolean): Signal | undefined {
    const now = this.#config.now(), routes = this.#actor(key).routes;
    let r = routes.get(route);
    if (!r || now - r.start >= LONG_MS) {
      routes.delete(route);
      r = { start: now, ids: new Set(), denied: new Set(), fired: new Set() };
      routes.set(route, r);
      if (routes.size > MAX_ROUTES) routes.delete(routes.keys().next().value!);
    }
    const seen = denied ? r.denied : r.ids, limit = denied ? MANY_DENIED : MANY_IDS, name = denied ? "denied" : "ids";
    if (seen.size < limit) seen.add(id);
    if (seen.size < limit || r.fired.has(name)) return undefined;
    r.fired.add(name);
    return denied
      ? { kind: "id-enumeration", score: 35, detail: `${limit} identifiants refusés ou absents sur ${route} en moins de dix minutes` }
      : { kind: "id-enumeration", score: 25, detail: `${limit} identifiants différents sur ${route} en moins de dix minutes` };
  }

  /** Charge d'attaque sur une route. `started` : assez d'acteurs différents pour y voir une seule attaque répartie. */
  campaign(route: string, key: string, count: boolean): { active: boolean; started: boolean } {
    const now = this.#config.now();
    let c = this.#campaigns.get(route);
    if (!c || (now - c.start >= LONG_MS && c.until <= now)) {
      if (!count) return { active: false, started: false };
      this.#campaigns.delete(route);
      c = { start: now, actors: new Set(), until: 0 };
      this.#campaigns.set(route, c);
      if (this.#campaigns.size > MAX_CAMPAIGNS) this.#campaigns.delete(this.#campaigns.keys().next().value!);
    }
    const before = c.until > now;
    if (count && c.actors.size < CAMPAIGN_ACTORS) c.actors.add(key);
    if (count && c.actors.size >= CAMPAIGN_ACTORS) c.until = now + LONG_MS;
    return { active: c.until > now, started: !before && c.until > now };
  }

  recordError(key: string, foreign = false): Signal | undefined {
    const a = this.#actor(key);
    const count = foreign ? ++a.foreignErrors : ++a.errors;
    if (count % 25 !== 0) return undefined;
    return { kind: "error-burst", score: 30, detail: `${count} erreurs 4xx en une minute` };
  }

  /** `foreign` : requête lancée par un site tiers. Elle peut faire ralentir l'acteur, jamais le bloquer. */
  add(key: string, signals: Signal[], foreign = false): { score: number; level: Level } {
    const a = this.#actor(key);
    const sum = signals.reduce((total, s) => total + s.score, 0);
    a.score = Math.min(200, a.score + sum);
    if (!foreign) a.own = Math.min(200, a.own + sum);
    return { score: Math.round(a.score), level: this.#level(a) };
  }

  current(key: string): Level { return this.#actors.has(key) ? this.#level(this.#actor(key)) : "none"; }

  #level({ score, own }: Actor): Level {
    const t = this.#config.thresholds;
    return own >= t.block ? "block" : score >= t.slow ? "slow" : score >= t.alert ? "alert" : "none";
  }

  block(key: string): boolean {
    const now = this.#config.now();
    for (const [k, until] of this.#blocks) if (until <= now) this.#blocks.delete(k);
    if (!this.#blocks.has(key) && this.#blocks.size >= this.#config.maxBlocks) return false;
    this.#blocks.set(key, now + this.#config.blockMs);
    return true;
  }

  isBlocked(key: string): boolean {
    const until = this.#blocks.get(key);
    if (until === undefined) return false;
    if (until > this.#config.now()) return true;
    this.unblock(key);
    return false;
  }

  /** Annule un blocage et remet le score à zéro. */
  unblock(key: string): boolean { this.#actors.delete(key); return this.#blocks.delete(key); }

  blocked(): Array<{ actor: string; until: string }> {
    return [...this.#blocks].filter(([, u]) => u > this.#config.now())
      .map(([actor, u]) => ({ actor, until: new Date(u).toISOString() }));
  }
}
