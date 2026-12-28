# Friday: URL Checks

How Friday reads a URL and the baseline rules it runs. The code is in [`engine/src/friday_engine/detection/`](../engine/src/friday_engine/detection/).

## Reading the URL like a browser does

A check is only useful if it looks at the host the browser will actually connect to. Before any rule runs, the URL is normalized:

| Step | Example |
|---|---|
| Only `http` and `https` are accepted | `javascript:`, `data:`, `file:` and `ftp:` are refused |
| Control characters are refused; surrounding spaces are trimmed | |
| `\` is treated as `/`, like browsers do for http(s) | `http://evil.example\@good.example/` goes to `evil.example` |
| Host lowercased, percent-decoded, NFKC-normalized, trailing dot removed | `ＥＸＡＭＰＬＥ.com.` → `example.com` |
| Full-width and ideographic dots become `.` | `例え。テスト` → `例え.テスト` |
| International names converted to punycode, and punycode decoded for display | `bücher.de` ↔ `xn--bcher-kva.de` |
| IPv4 in decimal, hex, octal or short form turned into dotted form | `http://3232235777/`, `http://0xC0.0xA8.1.1/` → `192.168.1.1` |
| IPv6 compressed | `[2001:DB8:0:0:0:0:0:1]` → `[2001:db8::1]` |
| Default ports dropped | `https://x.com:443/` → `https://x.com/` |

What gets stored is the **redacted** form: no username or password, no `#fragment`, and only the *names* of query parameters, not their values. `https://alice:pw@example.com/reset?token=abc#x` is stored as `https://example.com/reset?token`.

Anything that can't be parsed is an error, and the result is reported as **unknown**, never as "nothing found". That includes bad ports, invalid or out-of-range IPs, bad punycode, labels over 63 characters, hosts over 253 characters, and URLs over 8,192 characters.

## Rules

Each rule returns a signal with the evidence that made it fire, or nothing. The [risk engine](RISK_SCORING.md) combines the weights. No rule can call a URL safe or malicious.

| Rule | Fires when | Weight | Evidence |
|---|---|---|---|
| `url.ip_literal_host` | The host is an IP address, not a name | 0.4, or 0.1 on your own network or computer | `host`, `ip_version` |
| `url.obfuscated_ip` | The IPv4 address was written in decimal, hex, octal or short form | 0.6 | `host` |
| `url.userinfo_present` | There's text before `@` in the host part | 0.6 if it looks like a site (`paypal.com@evil.example`), else 0.3 | `looks_like_host`, `real_host` |
| `url.punycode_host` | The domain uses international characters | 0.2 | `host`, `shown_as` |
| `url.mixed_script_label` | One part of the domain mixes Latin with Cyrillic, Greek, Armenian or Cherokee, or mixes two of those | 0.7 | `label`, `scripts` |
| `url.lookalike_label` | Every non-Latin letter in a part of the domain imitates a Latin one | 0.6 | `label`, `looks_like` (e.g. `paypal`) |
| `url.excessive_subdomains` | The domain has more than 5 parts | 0.3 | `labels` |
| `url.unusual_port` | The port isn't the default for the scheme | 0.1 for 8080/8443, else 0.2 | `port` |
| `url.long_url` | The URL is over 200 characters | 0.1 | `length` |

Evidence never includes usernames, passwords or query values.

Every rule has fixtures in `engine/tests/test_detection_rules.py`, and a test fails if a rule is added without one.

## Limitations

These checks look at the address only. They are warning signs, not proof.

- **Page content isn't checked.** A phishing page on a clean-looking domain passes every rule.
- **No public suffix list.** "More than 5 parts" counts every label, so `a.b.c.example.co.uk` fires while `x.y.evil.com` doesn't. Only the reputation lookup knows about registered domains.
- **Look-alike detection is partial.** The confusable table covers the letters seen most often in real homograph attacks, not the full Unicode confusables list. Look-alikes that use only Latin letters (`rnicrosoft.com`, `paypa1.com`) aren't caught yet.
- **Legitimate international domains** get `url.punycode_host` (low weight) and can trip the look-alike rule if every letter happens to imitate Latin, e.g. some short Cyrillic words.
- **IDNA 2003.** Python's built-in codec is used, so a few characters (`ß`, `ς`) are mapped the older way and may differ from what a browser shows.
- **The path isn't redacted.** Tokens put in the path (`/reset/abc123`) are kept. Only query values, userinfo and fragments are removed.
- **No reputation data.** A known-bad domain with no odd features gets no signal unless reputation lookups are turned on.
- **Redirects aren't followed.** Only the URL as given is checked.

## File checks

The rules for a file you pick are in [`engine/src/friday_engine/files/`](../engine/src/friday_engine/files/). They use the name and the first 64 bytes.

| Rule | Fires when | Weight |
|---|---|---|
| `file.double_extension` | A program is named like a document (`invoice.pdf.exe`) | 0.7 |
| `file.hidden_direction` | The name has invisible characters that reverse the text | 0.7 |
| `file.type_mismatch` | The contents don't match the name | 0.8 if a "document" is really a program, else 0.3 |
| `file.macro_document` | It's an Office file type that can hold macros | 0.4 |
| `file.executable` | It can run code | 0.2 |

This isn't a virus scan. Malware in a file with an honest name and type gets no warning.
