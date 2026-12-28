# Friday: Privacy

## What leaves your computer

**By default, nothing.** There's no telemetry, no account and no update check. A test runs a full check with networking blocked.

Two features are off until you turn them on:

| Feature | What's sent | To whom |
|---|---|---|
| Reputation lookups | The site's registered domain, e.g. `example.com` for `https://mail.example.com/inbox?id=5` | [Quad9](https://quad9.net), a non-profit DNS service, over an encrypted connection. Like any server, it sees your IP address |
| AI explanations | The result, without the address's path or query | Ollama **on this computer**. Other addresses are refused |

Lookups are never made for IP addresses or private network names like `printer.lan`. Answers are kept for a while (a day for "no record"), so the same domain isn't asked about on every visit.

Official help pages open in your browser, but only when you choose one and confirm.

## What's stored

One database, readable only by your user account:

- macOS: `~/Library/Application Support/Friday Security/friday.db`
- Linux: `~/.local/share/friday-security/friday.db`

It holds a record of the pages you checked or opened with the extension on: the address without passwords, `#fragment` or query values, the time, and the result. **That is a form of browsing history.** It's removed after 30 days unless you change that. The path is kept, so a secret in the path (`/reset/abc123`) would be too.

It also holds your settings, the sites you marked as fine, AI explanations, cached lookups, and an activity log that has no addresses in it. See [STORAGE.md](STORAGE.md).

For a file you check, the name, size, type and SHA-256 hash are used, and the name and hash are stored. The contents are read by the page in your browser and aren't sent to Friday's engine.

The results on the "This computer" page aren't stored.

## Your controls

In **Settings** you can export everything as JSON, delete everything, or change how long results are kept. Single results can be deleted from their page. "Delete everything" also overwrites the deleted data in the file.
