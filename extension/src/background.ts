import { type HostPort, Monitor } from "./lib/monitor";
import { HOST_NAME, type ResultReply } from "./lib/protocol";
import { describe, type TabState } from "./lib/view";

function connect(): HostPort {
  const port = chrome.runtime.connectNative(HOST_NAME);
  return {
    postMessage: (message) => {
      port.postMessage(message);
    },
    onMessage: (listener) => {
      port.onMessage.addListener(listener);
    },
    onDisconnect: (listener) => {
      port.onDisconnect.addListener(() => {
        // Reading lastError also stops Chrome reporting it as unhandled.
        const reason = chrome.runtime.lastError?.message;
        if (reason !== undefined) console.debug("Friday host:", reason);
        listener();
      });
    },
  };
}

function show(tabId: number, state: TabState): void {
  const view = describe(state);
  // The tab can close at any moment, and then there's nothing left to update.
  const ignore = (): void => undefined;
  chrome.action.setBadgeText({ tabId, text: view.badge }).catch(ignore);
  chrome.action
    .setBadgeBackgroundColor({ tabId, color: view.color })
    .catch(ignore);
  chrome.action
    .setTitle({ tabId, title: `Friday: ${view.title}` })
    .catch(ignore);
}

function alertUser(result: ResultReply): void {
  void chrome.notifications.create({
    type: "basic",
    iconUrl: "icon.png",
    title: "This page's address looks suspicious",
    message: result.reasons[0] ?? "It's on a list of known-bad domains.",
  });
}

const monitor = new Monitor({
  connect,
  show,
  alert: alertUser,
  now: () => Date.now(),
});

chrome.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (tab.active && (change.url !== undefined || change.status === "complete"))
    monitor.check(tabId, tab.url);
});

chrome.tabs.onActivated.addListener(({ tabId }) => {
  chrome.tabs.get(tabId).then(
    (tab) => {
      monitor.check(tabId, tab.url);
    },
    () => undefined, // already closed
  );
});

chrome.tabs.onRemoved.addListener((tabId) => {
  monitor.forget(tabId);
});

// Only the extension's own popup can send this: there's no externally_connectable entry.
chrome.runtime.onMessage.addListener((message: unknown, _sender, reply) => {
  if (message !== "state") return false;
  void chrome.tabs
    .query({ active: true, lastFocusedWindow: true })
    .then(([tab]) => {
      if (tab?.id === undefined) {
        reply({ kind: "not_checked" } satisfies TabState);
        return;
      }
      monitor.check(tab.id, tab.url);
      reply(monitor.state(tab.id));
    });
  return true;
});
