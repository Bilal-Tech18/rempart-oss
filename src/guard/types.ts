import type { IncomingMessage } from "node:http";

export type Level = "none" | "alert" | "slow" | "block";
export type Mode = "monitor" | "enforce";
export type SignalKind =
  | "canary-used" | "decoy-hit" | "attack-payload" | "payload-mutation"
  | "id-enumeration" | "campaign" | "path-sweep" | "error-burst" | "tool-user-agent";

export interface Signal { kind: SignalKind; score: number; detail: string }

export interface GuardEvent {
  at: string;
  type: "signal" | "blocked" | "block-skipped" | "campaign";
  mode: Mode;
  actor: string;
  method: string;
  /** Chemin sans query string : elle peut contenir des données personnelles. */
  path: string;
  signals: Signal[];
  score: number;
  /** Niveau calculé. En mode monitor, il n'est jamais appliqué. */
  level: Level;
}

export interface GuardRequest extends IncomingMessage {
  originalUrl?: string;
  ip?: string;
  body?: unknown;
}

export interface GuardOptions {
  /** "monitor" (défaut) observe sans jamais ralentir ni bloquer. */
  mode?: Mode;
  /** Secret d'au moins 32 caractères signant les clés piégées. Aléatoire si absent. */
  secret?: string;
  /** Identifiant d'un compte DÉJÀ authentifié. Ne jamais renvoyer une valeur choisie par le client. */
  identify?: (req: GuardRequest) => string | undefined;
  onEvent?: (event: GuardEvent) => void;
  /** Chemins (préfixes) à ne jamais analyser, par ex. un webhook. */
  ignorePaths?: string[];
  decoys?: boolean;
  blockMs?: number;
  slowMs?: number;
  /** Plafond de blocages simultanés : limite les dégâts d'un faux positif massif. */
  maxBlocks?: number;
  maxActors?: number;
  thresholds?: { alert: number; slow: number; block: number };
  now?: () => number;
}
