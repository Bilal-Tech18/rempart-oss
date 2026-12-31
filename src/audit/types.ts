export type Severity = "critical" | "high" | "medium" | "low";
export type Verdict = "confirmed" | "needs_review" | "false_positive";
export interface Edit { old_text: string; new_text: string }
export interface Finding {
  id: string; source: string; rule: string; title: string; severity: Severity;
  file?: string; line?: number; verdict: Verdict; explanation: string; fix: string;
  /** Conclusion de la seconde passe. */
  exploitability?: "exploitable" | "latent" | "refuted" | "uncertain";
  check?: { attacker: string; reason: string; file?: string; proof?: string };
  /** Même faille, vue ailleurs. */
  also?: { id: string; title: string; file?: string; line?: number }[];
  /** Relecture du patch par un second passage, sans l'exécuter. */
  patchReview?: { status: "ok" | "incomplete" | "broken"; reason: string };
  /** Avis déjà donné par une personne, sur ce même code. */
  decision?: { status: "fausse" | "acceptée"; reason: string; date: string };
  /** Avec --diff : la faille touche-t-elle une ligne modifiée ? Absent si on ne sait pas. */
  changed?: boolean;
  evidence?: string; edits?: Edit[]; patch?: string;
}
export interface Coverage { name: string; status: "ok" | "partial" | "skipped" | "failed"; detail: string }
