import { readFileSync } from "node:fs";

import { expect, it } from "vitest";

const manifest = JSON.parse(
  readFileSync("public/manifest.json", "utf8"),
) as Record<string, unknown>;

// A new permission is a design change. It has to be added here and to docs/EXTENSION.md (T3).
it("asks for exactly the documented permissions", () => {
  expect(manifest["permissions"]).toEqual([
    "tabs",
    "nativeMessaging",
    "notifications",
  ]);
});

it.each([
  "host_permissions",
  "optional_permissions",
  "optional_host_permissions",
  "content_scripts",
  "externally_connectable",
  "web_accessible_resources",
])("has no %s", (key) => {
  expect(manifest).not.toHaveProperty(key);
});

it("doesn't run in incognito windows", () => {
  expect(manifest["incognito"]).toBe("not_allowed");
});
