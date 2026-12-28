/**
 * Messages exchanged with the native host. The Python side is in
 * engine/src/friday_engine/host/messages.py and rejects anything else.
 */

export const HOST_NAME = "com.friday.host";

export interface AnalyzeUrl {
  type: "analyze_url";
  url: string;
  tab_id: number;
  ts: number;
}

export type Verdict = "not_detected" | "unknown" | "suspicious";
export type Level = "none" | "low" | "medium" | "high";

export interface ResultReply {
  type: "result";
  tab_id: number;
  verdict: Verdict;
  severity: Level;
  confidence: Level;
  reasons: string[];
  alert: boolean;
}

export interface ErrorReply {
  type: "error";
  code: string;
  tab_id: number | null;
}

const VERDICTS: readonly unknown[] = ["not_detected", "unknown", "suspicious"];
const LEVELS: readonly unknown[] = ["none", "low", "medium", "high"];

/** Check a reply before using it. Anything unexpected is treated as no reply at all. */
export function parseReply(raw: unknown): ResultReply | ErrorReply | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (r["type"] === "error" && typeof r["code"] === "string") {
    const tab = r["tab_id"];
    return {
      type: "error",
      code: r["code"],
      tab_id: typeof tab === "number" ? tab : null,
    };
  }
  const reasons = r["reasons"];
  if (
    r["type"] === "result" &&
    typeof r["tab_id"] === "number" &&
    VERDICTS.includes(r["verdict"]) &&
    LEVELS.includes(r["severity"]) &&
    LEVELS.includes(r["confidence"]) &&
    typeof r["alert"] === "boolean" &&
    Array.isArray(reasons) &&
    reasons.every((x): x is string => typeof x === "string")
  ) {
    return {
      type: "result",
      tab_id: r["tab_id"],
      verdict: r["verdict"] as Verdict,
      severity: r["severity"] as Level,
      confidence: r["confidence"] as Level,
      reasons,
      alert: r["alert"],
    };
  }
  return null;
}
