import { type AnalyzeUrl, parseReply, type ResultReply } from "./protocol";
import { prepareUrlForAnalysis } from "./url";
import type { TabState } from "./view";

/** The part of chrome.runtime.Port that's needed, so tests can stand in for it. */
export interface HostPort {
  postMessage(message: AnalyzeUrl): void;
  onMessage(listener: (raw: unknown) => void): void;
  onDisconnect(listener: () => void): void;
}

export interface Hooks {
  connect(): HostPort;
  show(tabId: number, state: TabState): void;
  alert(result: ResultReply): void;
  now(): number;
}

export const RETRY_AFTER_MS = 15_000;

interface Tab {
  /** The address last sent. Kept in memory only, so an unchanged page isn't sent twice. */
  url: string | null;
  state: TabState;
  /** How many requests are still waiting for a reply. Only the newest one counts. */
  waiting: number;
}

/**
 * Sends each tab's address to Friday and keeps track of the answers. If Friday
 * isn't there it says so and tries again later. It never throws (FR-B4).
 */
export class Monitor {
  private readonly tabs = new Map<number, Tab>();
  private port: HostPort | null = null;
  private failedAt = Number.NEGATIVE_INFINITY;

  constructor(private readonly hooks: Hooks) {}

  check(tabId: number, rawUrl: string | undefined): void {
    const url = rawUrl === undefined ? null : prepareUrlForAnalysis(rawUrl);
    const tab = this.tabs.get(tabId) ?? {
      url: null,
      state: { kind: "not_checked" },
      waiting: 0,
    };
    this.tabs.set(tabId, tab);

    const settled =
      tab.state.kind === "result" || tab.state.kind === "checking";
    if (url === null) {
      tab.url = null;
      this.set(tabId, tab, { kind: "not_checked" });
      return;
    }
    if (url === tab.url && settled) {
      this.hooks.show(tabId, tab.state); // Chrome clears badges on navigation
      return;
    }

    tab.url = url;
    const port = this.open();
    if (port === null) {
      this.set(tabId, tab, { kind: "offline" });
      return;
    }
    tab.waiting += 1;
    this.set(tabId, tab, { kind: "checking" });
    try {
      port.postMessage({
        type: "analyze_url",
        url,
        tab_id: tabId,
        ts: this.hooks.now(),
      });
    } catch {
      this.lost();
    }
  }

  forget(tabId: number): void {
    this.tabs.delete(tabId);
  }

  state(tabId: number): TabState {
    return this.tabs.get(tabId)?.state ?? { kind: "not_checked" };
  }

  private set(tabId: number, tab: Tab, state: TabState): void {
    tab.state = state;
    this.hooks.show(tabId, state);
  }

  private open(): HostPort | null {
    if (this.port !== null) return this.port;
    if (this.hooks.now() - this.failedAt < RETRY_AFTER_MS) return null;
    try {
      const port = this.hooks.connect();
      port.onMessage((raw) => {
        this.receive(raw);
      });
      port.onDisconnect(() => {
        if (this.port === port) this.lost();
      });
      this.port = port;
    } catch {
      this.failedAt = this.hooks.now();
    }
    return this.port;
  }

  private lost(): void {
    this.port = null;
    this.failedAt = this.hooks.now();
    for (const [id, tab] of this.tabs) {
      tab.waiting = 0;
      if (tab.state.kind === "checking") this.set(id, tab, { kind: "offline" });
    }
  }

  private receive(raw: unknown): void {
    const reply = parseReply(raw);
    if (reply === null) return;
    if (reply.tab_id === null) {
      // The host couldn't say which tab this was about, so no pending answer can be trusted.
      for (const [id, tab] of this.tabs) {
        tab.waiting = 0;
        if (tab.state.kind === "checking")
          this.set(id, tab, { kind: "failed" });
      }
      return;
    }
    const tab = this.tabs.get(reply.tab_id);
    if (tab === undefined || tab.waiting === 0) return;
    tab.waiting -= 1;
    // Replies come back in order. If more are due, this one is for a page already left.
    if (tab.waiting > 0) return;
    // The tab moved on to a page that isn't checked, such as a new tab page.
    if (tab.url === null) return;
    if (reply.type === "error") {
      this.set(reply.tab_id, tab, { kind: "failed" });
      return;
    }
    this.set(reply.tab_id, tab, { kind: "result", result: reply });
    if (reply.alert) this.hooks.alert(reply);
  }
}
