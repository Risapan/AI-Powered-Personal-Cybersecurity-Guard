# Friday: Chrome Extension

The extension tells Friday which address the active tab is on and shows the answer on its toolbar button. The code is in [`extension/`](../extension/).

## Permissions

| Permission | Why it's needed | What it's not used for |
|---|---|---|
| `tabs` | To read the address of the active tab | Page content, form fields, other tabs' titles or history |
| `nativeMessaging` | To talk to Friday on this computer. It makes no network requests | |
| `notifications` | To warn about a suspicious page | |

There are no host permissions and no content scripts, so Chrome itself stops the extension from reading pages or cookies. It's switched off in incognito windows. A test fails if the manifest asks for anything else.

## What's sent

```json
{ "type": "analyze_url", "url": "https://example.com/a?b=c", "tab_id": 12, "ts": 1782900000000 }
```

The `#fragment` is removed first. Only `http` and `https` addresses are sent, and an unchanged page isn't sent again. Friday refuses messages with any other field, messages over 16 KB, and more than 40 messages in 10 seconds.

## What the button shows

| Badge | Meaning |
|---|---|
| none | Nothing significant found, or a page that isn't checked, such as Chrome's settings |
| `!` | Suspicious |
| `?` | Friday couldn't decide |
| `–` | Friday isn't running, so pages aren't being checked |

If Friday isn't there, the extension says so and tries again on later page loads.

## Installing

```sh
cd engine && uv sync && uv run friday install-host
cd ../extension && npm ci && npm run build
```

Then open `chrome://extensions`, turn on **Developer mode**, choose **Load unpacked** and pick `extension/dist`. Restart Chrome if it was open.

`install-host` writes one file, `com.friday.host.json`, in Chrome's `NativeMessagingHosts` folder. It tells Chrome where Friday is and that only this extension may start it. The extension's ID is the same on every machine because the public key in `manifest.json` is fixed. If you move the project folder, run `install-host` again. `uv run friday uninstall-host` removes the file.
