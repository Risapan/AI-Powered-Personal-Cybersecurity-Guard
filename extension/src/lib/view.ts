import type { ResultReply } from "./protocol";

/** What Friday knows about one tab. */
export type TabState =
  | { kind: "not_checked" }
  | { kind: "checking" }
  | { kind: "offline" }
  | { kind: "failed" }
  | { kind: "result"; result: ResultReply };

export interface View {
  badge: string;
  color: string;
  title: string;
  detail: string;
  reasons: string[];
}

const GREY = "#5f6b68";

/**
 * How a state is shown. The badge always has a character as well as a colour, and no
 * wording here ever says a site is safe (NFR-7, T25).
 */
export function describe(state: TabState): View {
  const plain = (badge: string, title: string, detail: string): View => ({
    badge,
    color: GREY,
    title,
    detail,
    reasons: [],
  });
  switch (state.kind) {
    case "not_checked":
      return plain(
        "",
        "Not checked",
        "Friday only checks ordinary web pages (http and https).",
      );
    case "checking":
      return plain("", "Checking…", "");
    case "offline":
      return plain(
        "–",
        "Friday isn't running",
        "Pages aren't being checked. Run 'friday install-host', then restart Chrome.",
      );
    case "failed":
      return plain("?", "Unknown", "Friday couldn't check this address.");
    case "result": {
      const { verdict, severity, confidence, reasons } = state.result;
      if (verdict === "suspicious") {
        return {
          badge: "!",
          color: "#a3341f",
          title: "Suspicious",
          detail: `Severity: ${severity}. Confidence: ${confidence}.`,
          reasons,
        };
      }
      if (verdict === "unknown") {
        return { ...plain("?", "Unknown", "Friday couldn't decide."), reasons };
      }
      return {
        ...plain("", "Nothing significant found", ""),
        detail: reasons.length > 0 ? "Minor signs only:" : "",
        reasons,
      };
    }
  }
}
