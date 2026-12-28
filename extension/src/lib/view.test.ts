import { describe as group, expect, it } from "vitest";

import type { ResultReply } from "./protocol";
import { describe, type TabState } from "./view";

const base: ResultReply = {
  type: "result",
  tab_id: 1,
  verdict: "not_detected",
  severity: "none",
  confidence: "low",
  reasons: [],
  alert: false,
};
const states: TabState[] = [
  { kind: "not_checked" },
  { kind: "checking" },
  { kind: "offline" },
  { kind: "failed" },
  { kind: "result", result: base },
  { kind: "result", result: { ...base, verdict: "unknown" } },
  {
    kind: "result",
    result: { ...base, verdict: "suspicious", severity: "high" },
  },
];

group("describe", () => {
  it.each(states)("never says safe or malicious: $kind", (state) => {
    const view = describe(state);
    expect(`${view.title} ${view.detail}`).not.toMatch(/\bsafe\b|malicious/i);
  });

  it("shows severity and confidence separately", () => {
    const view = describe({
      kind: "result",
      result: { ...base, verdict: "suspicious", severity: "high" },
    });
    expect(view.detail).toBe("Severity: high. Confidence: low.");
    expect(view.badge).toBe("!"); // not colour alone
  });

  it("doesn't look like a clean result when Friday is offline", () => {
    expect(describe({ kind: "offline" }).badge).not.toBe(
      describe({ kind: "result", result: base }).badge,
    );
  });
});
