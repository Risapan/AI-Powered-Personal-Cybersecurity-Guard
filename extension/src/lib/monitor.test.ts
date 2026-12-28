import { beforeEach, describe, expect, it } from "vitest";

import { type HostPort, Monitor, RETRY_AFTER_MS } from "./monitor";
import type { AnalyzeUrl, ResultReply } from "./protocol";
import type { TabState } from "./view";

function result(tabId: number, extra: Partial<ResultReply> = {}): ResultReply {
  return {
    type: "result",
    tab_id: tabId,
    verdict: "not_detected",
    severity: "none",
    confidence: "low",
    reasons: [],
    alert: false,
    ...extra,
  };
}

class FakeHost implements HostPort {
  sent: AnalyzeUrl[] = [];
  reply: (raw: unknown) => void = () => undefined;
  disconnect: () => void = () => undefined;
  postMessage(message: AnalyzeUrl): void {
    this.sent.push(message);
  }
  onMessage(listener: (raw: unknown) => void): void {
    this.reply = listener;
  }
  onDisconnect(listener: () => void): void {
    this.disconnect = listener;
  }
}

let hosts: FakeHost[];
let clock: number;
let available: boolean;
let shown: Map<number, TabState>;
let alerts: ResultReply[];
let monitor: Monitor;

const host = (): FakeHost => {
  const last = hosts.at(-1);
  if (last === undefined) throw new Error("no connection was made");
  return last;
};

beforeEach(() => {
  hosts = [];
  clock = 1_000_000;
  available = true;
  shown = new Map();
  alerts = [];
  monitor = new Monitor({
    connect: () => {
      if (!available) throw new Error("no host");
      hosts.push(new FakeHost());
      return host();
    },
    show: (id, state) => shown.set(id, state),
    alert: (r) => alerts.push(r),
    now: () => clock,
  });
});

describe("Monitor", () => {
  it("sends only the address, tab id and time, without the fragment", () => {
    monitor.check(1, "https://a.example/x#token=secret");
    expect(host().sent).toEqual([
      {
        type: "analyze_url",
        url: "https://a.example/x",
        tab_id: 1,
        ts: clock,
      },
    ]);
    expect(shown.get(1)).toEqual({ kind: "checking" });
  });

  it("shows the result", () => {
    monitor.check(1, "https://a.example/");
    host().reply(result(1));
    expect(monitor.state(1)).toEqual({ kind: "result", result: result(1) });
    expect(alerts).toEqual([]);
  });

  it("alerts only when the host says so", () => {
    monitor.check(1, "https://a.example/");
    const bad = result(1, {
      verdict: "suspicious",
      severity: "high",
      alert: true,
    });
    host().reply(bad);
    expect(alerts).toEqual([bad]);
  });

  it("doesn't send the same address twice", () => {
    monitor.check(1, "https://a.example/");
    monitor.check(1, "https://a.example/");
    host().reply(result(1));
    monitor.check(1, "https://a.example/#other");
    expect(host().sent).toHaveLength(1);
  });

  it("ignores a late reply for a page the tab has left", () => {
    monitor.check(1, "https://bad.example/");
    monitor.check(1, "https://good.example/");
    host().reply(
      result(1, { verdict: "suspicious", severity: "high", alert: true }),
    );
    expect(monitor.state(1)).toEqual({ kind: "checking" });
    expect(alerts).toEqual([]);
    host().reply(result(1));
    expect(monitor.state(1)).toEqual({ kind: "result", result: result(1) });
  });

  it("ignores a reply after moving to a page that isn't checked", () => {
    monitor.check(1, "https://a.example/");
    monitor.check(1, "chrome://newtab/");
    host().reply(result(1, { alert: true }));
    expect(monitor.state(1)).toEqual({ kind: "not_checked" });
    expect(alerts).toEqual([]);
  });

  it.each(["chrome://settings", "file:///etc/hosts", undefined])(
    "never sends %s",
    (url) => {
      monitor.check(1, url);
      expect(hosts).toHaveLength(0);
      expect(shown.get(1)).toEqual({ kind: "not_checked" });
    },
  );

  it("says so when Friday isn't there, then tries again later", () => {
    available = false;
    monitor.check(1, "https://a.example/");
    expect(shown.get(1)).toEqual({ kind: "offline" });

    available = true;
    monitor.check(1, "https://a.example/");
    expect(hosts).toHaveLength(0); // still waiting before the next attempt

    clock += RETRY_AFTER_MS;
    monitor.check(1, "https://a.example/");
    expect(shown.get(1)).toEqual({ kind: "checking" });
  });

  it("goes offline when the host disconnects while checking", () => {
    monitor.check(1, "https://a.example/");
    host().disconnect();
    expect(shown.get(1)).toEqual({ kind: "offline" });
  });

  it("reports unknown when the host sends an error", () => {
    monitor.check(1, "https://a.example/");
    host().reply({ type: "error", code: "internal", tab_id: 1 });
    expect(shown.get(1)).toEqual({ kind: "failed" });
    monitor.check(2, "https://b.example/");
    host().reply({ type: "error", code: "rate_limited", tab_id: null });
    expect(shown.get(2)).toEqual({ kind: "failed" });
  });

  it.each([null, "hi", {}, { ...result(1), verdict: "safe" }])(
    "ignores a malformed reply %j",
    (raw) => {
      monitor.check(1, "https://a.example/");
      host().reply(raw);
      expect(monitor.state(1)).toEqual({ kind: "checking" });
    },
  );

  it("forgets closed tabs", () => {
    monitor.check(1, "https://a.example/");
    monitor.forget(1);
    host().reply(result(1, { alert: true }));
    expect(monitor.state(1)).toEqual({ kind: "not_checked" });
    expect(alerts).toEqual([]);
  });
});
