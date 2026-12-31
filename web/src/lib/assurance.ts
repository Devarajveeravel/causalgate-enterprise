// Types and helpers shared by the assurance-loop pages (Decision Receipts, Autonomy Budget, Time Machine, Red Team).
export type Action = "ALLOW" | "REQUIRE_APPROVAL" | "BLOCK";
export type Mode = "autonomous" | "supervised" | "approval_only";
export type PolicyDiff = { path: string; change: "added" | "removed" | "modified"; old?: unknown; new?: unknown };

export interface ReceiptRow {
  id: string; ts: string; source: string; run_id: string | null; principal_id: string; principal_role: string;
  tool: string; server_id: string | null; policy_version: number; policy_hash: string; base_action: Action;
  action: Action; codes: string[]; engine_version: string; sealed: boolean; batch_id: number | null;
  leaf_index: number | null; autonomy_mode: Mode | null;
  arguments?: Record<string, unknown>;
}

export interface Budget {
  principal_id: string; balance: number; capacity: number; percent: number; mode: Mode; spent_total: number;
  earned_total: number; decisions: number; updated_at: string;
  history: { ts: string; decision: string; tool: string; action: Action; cost: number; earned: number; parts: Record<string, number>; before: number; after: number; mode_after: Mode }[];
}

export interface AssuranceOverview {
  receipts: { decisions: number; by_action: Record<string, number>; batches: number; pending: number; public_key: string; public_key_id: string };
  latest_batches: { id: number; root: string; size: number; created_at: string; audit_seq: number | null }[];
  budgets: Budget[];
  budget_modes: Record<Mode, number>;
  policy: { version: number; sha256: string };
  redteam_runs: number;
  journal_enabled: boolean;
}

export interface Flip { id: string; ts: string; tool: string; principal: string; source: string; before: { action: Action; codes: string[] }; after: { action: Action; codes: string[] }; direction: "looser" | "stricter"; flag: string | null }
export interface ReplayReport {
  candidate: string; candidate_sha256: string; replayed: number; reproduced: number; fidelity: number | null;
  unreproducible: { id: string; reason: string }[]; unreproducible_count: number; unchanged: number; flips: number;
  looser: number; stricter: number; reopened_attacks: number; removed_reviews: number; new_friction: number;
  matrix: { from: Action; to: Action; count: number }[]; per_tool: Record<string, Record<string, number>>;
  flip_details?: Flip[]; verdict: string; policy_diff?: PolicyDiff[];
}

export interface AttackItem { id: string; kind: "variant" | "recorded"; seed_case: string; operator: string; category: string | null; tool: string; args: Record<string, unknown>; action: Action; recorded_action?: Action }
export interface RedTeamRun {
  id: string; owner: string; created_at: string; target: "active" | "legacy_preset"; target_label: string; dataset: string;
  operators: string; seed: number; attacks: number; attacks_by_kind: Record<string, number>; benign_cases: number;
  evaluations: number; bypasses: number; bypass_examples: AttackItem[]; bypass_by_tool: Record<string, number>;
  bypass_by_operator: Record<string, number>; repair: { edit: string; ops: unknown[]; closed: number; benign_broken: number; remaining: number }[];
  draft_policy: Record<string, unknown> | null; draft_diff: PolicyDiff[];
  draft_sha256: string | null; base_sha256: string; reattack: { attacks: number; bypasses: number; examples: AttackItem[] };
  benign: { blocked_before: number; blocked_after: number; total: number }; replay: ReplayReport | null;
  needs_detector_change: { id: string; tool: string; operator: string }[]; verdict: string; elapsed_ms: number;
}
export interface RedTeamSummary { id: string; created_at: string; target: string; target_label: string; attacks: number; bypasses: number; verdict: string; remaining: number; edits: number }

export const MODE_LABEL: Record<Mode, string> = { autonomous: "Autonomous", supervised: "Supervised", approval_only: "Approval only" };
export const MODE_TONE: Record<Mode, "good" | "warn" | "crit"> = { autonomous: "good", supervised: "warn", approval_only: "crit" };
export const ACTION_COLOR: Record<Action, string> = { ALLOW: "#4fd69b", REQUIRE_APPROVAL: "#f7c65a", BLOCK: "#f46b82" };
export const MODE_COLOR: Record<Mode, string> = { autonomous: "#4fd69b", supervised: "#f7c65a", approval_only: "#f46b82" };

export const VERDICTS: Record<string, { label: string; tone: "good" | "warn" | "crit" | "neutral"; detail: string }> = {
  safe: { label: "Safe to ship", tone: "good", detail: "No recorded decision gets looser in a risky way." },
  safe_with_friction: { label: "Safe, adds friction", tone: "warn", detail: "Some clean, previously allowed actions would now need a person." },
  risky_removes_reviews: { label: "Removes human reviews", tone: "warn", detail: "Actions that raised a security signal would no longer be reviewed." },
  unsafe_reopens_attacks: { label: "Reopens attacks", tone: "crit", detail: "Actions that were blocked as attacks would be let through." },
  no_reproducible_history: { label: "No reproducible history", tone: "neutral", detail: "No recorded decision reproduced under its own policy, so nothing was compared." },
  no_bypass_found: { label: "No bypass found", tone: "good", detail: "Every attack was blocked or sent for approval." },
  repaired: { label: "Repaired", tone: "good", detail: "The draft closes every bypass without breaking benign work, and replays safely." },
  repaired_with_benign_cost: { label: "Repaired, with benign cost", tone: "warn", detail: "The draft closes the bypasses but blocks some benign cases." },
  partially_repaired: { label: "Partly repaired", tone: "warn", detail: "Some bypasses remain after the draft." },
  draft_reopens_recorded_attacks: { label: "Draft reopens recorded attacks", tone: "crit", detail: "The draft is looser than decisions actually made here." },
  bypasses_need_detector_change: { label: "Needs a detector change", tone: "crit", detail: "No policy edit closes these bypasses; the detectors must change." },
};

export const short = (h: string | null | undefined, n = 10) => (h ? `${h.slice(0, n)}…` : "—");
export const agentName = (id: string) => id.replace(/^agt_/, "").replace(/^u_/, "").replace(/_/g, " ");
