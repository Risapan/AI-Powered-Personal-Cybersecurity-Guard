import { describe, type TabState } from "./lib/view";

function element(id: string): HTMLElement {
  const found = document.getElementById(id);
  if (found === null) throw new Error(`missing #${id}`);
  return found;
}

function render(state: TabState): void {
  const view = describe(state);
  element("title").textContent = view.title;
  element("detail").textContent = view.detail;
  element("reasons").replaceChildren(
    ...view.reasons.map((reason) => {
      const item = document.createElement("li");
      item.textContent = reason;
      return item;
    }),
  );
}

async function refresh(): Promise<void> {
  const state = await chrome.runtime.sendMessage<string, TabState>("state");
  render(state);
  if (state.kind === "checking") setTimeout(() => void refresh(), 200);
}

void refresh();
