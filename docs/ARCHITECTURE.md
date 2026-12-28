# Friday: Architecture

This doc covers how Friday is split into parts, how data moves between them, and where the trust boundaries are. The requirement IDs (FR-*, NFR-*) refer to [REQUIREMENTS.md](REQUIREMENTS.md). The threats and mitigations for each boundary are in [THREAT_MODEL.md](THREAT_MODEL.md).

## Overview

```mermaid
flowchart LR
  subgraph Browser["Chrome (untrusted web content)"]
    EXT["Extension<br/>(URL collector)"]
  end

  subgraph Device["Your computer (local only)"]
    NH["Native messaging host"]
    subgraph Engine["Friday engine (Python)"]
      DET["Detection engine"]
      RISK["Risk engine"]
      POL["Policy / approval"]
      LLMA["LLM adapter"]
      TIA["Threat-intel adapters"]
      STORE[("SQLite")]
    end
    API["Local API<br/>127.0.0.1 + token"]
    UI["Dashboard<br/>(in your browser)"]
    OLL["Ollama<br/>(optional)"]
  end

  TI["Quad9<br/>(optional, opt-in)"]

  EXT -- "TB1: URL + tab id<br/>(stdio, JSON)" --> NH
  NH --> DET --> RISK --> STORE
  RISK --> TIA
  TIA -- "TB4: domain only" --> TI
  RISK --> LLMA
  LLMA -- "TB3: structured finding" --> OLL
  UI -- "TB2: HTTP on loopback" --> API --> STORE
  API --> POL
  POL -- "TB5: allowlisted actions,<br/>after you confirm" --> Device
```

## Components

The eight parts have one job each. They only talk to each other through the typed interfaces described below.

| # | Component | Job | Runs as |
|---|---|---|---|
| 1 | **Browser collector** | Sends the active tab's URL to the engine when the tab changes. Nothing else from the page | Chrome MV3 extension (service worker) |
| 2 | **Detection engine** | Parses and normalizes the URL, then runs deterministic rules. Each rule returns a `Signal` | Python library |
| 3 | **Threat-intel adapters** | Optional reputation lookups. Off by default, sends the smallest indicator possible, caches results | Python library |
| 4 | **Risk engine** | Turns signals (and any intel result) into a `Finding` with severity, confidence, verdict, and limitations | Python library |
| 5 | **LLM adapter** | Asks a local model to explain a finding in plain words. Can't change the verdict or trigger anything | Python library, talks to Ollama over loopback HTTP |
| 6 | **Policy / approval** | The only thing allowed to propose or carry out an action. Fixed allowlist, needs your confirmation, logs every outcome | Python library |
| 7 | **Dashboard** | Overview, finding details, history, settings, consent | Web page served by the local API (plain HTML and JavaScript) |
| 8 | **Storage** | Settings, findings, feedback, intel cache, and audit log, with retention and delete-all | SQLite (WAL mode) with migrations |

The detection, risk, intel, LLM, policy, and storage parts all live in one Python package (`engine/`). They're separate modules rather than separate services, because there's no reason to pay for extra processes and ports on a personal machine. The package has two commands:

- **Native messaging host** (`friday-host`): Chrome starts it and talks to it over stdin/stdout.
- **Command line** (`friday`): `friday ui` starts the local API, a small FastAPI app that only the dashboard uses.

Both entry points share the same SQLite file. WAL mode lets the API read while the host writes.

## Why native messaging for the extension

The two options I considered for connecting the extension to the engine:

| | Native messaging | HTTP on 127.0.0.1 |
|---|---|---|
| Open port | None | Yes. Any local process or web page can try to reach it |
| Caller identity | Chrome only launches the host for extension IDs listed in the host manifest (`allowed_origins`) | Needs a token, origin checks, and Host-header checks |
| DNS rebinding / CSRF from websites | Not possible, because there's no listener | Has to be defended against explicitly |
| Cost | A host manifest has to be installed per browser and OS | Simpler to develop |

Native messaging removes a whole class of local-API attacks from the browser path, so I'm using it there. The dashboard still needs an API, so that one is locked down as described next.

## Local API rules (dashboard only)

- Binds to `127.0.0.1` only, never `0.0.0.0` (NFR-2).
- Every request needs a bearer token. The token is random (32 bytes), created at first run, and stored in a file only the user can read (`0600`). `friday ui` opens the dashboard with the token in the URL fragment, which browsers never send to a server. The page keeps it for that tab only and removes it from the address bar.
- It rejects any `Host` header other than `127.0.0.1:<port>` or `localhost:<port>`. This blocks DNS rebinding.
- No CORS headers, so web pages can't read responses.
- Request and response bodies are validated against the same schemas the engine uses. Unknown fields are rejected.
- The API is read-mostly. Anything that changes the system goes through the policy layer and needs your confirmation in the UI.

## Main data flow: checking a URL

1. A tab finishes navigating. The extension takes the URL and **drops the fragment** (`#...`) before sending.
2. The extension sends `{type: "analyze_url", url, tab_id, ts}` to the native host.
3. The host validates the message (size cap, schema, rate limit) and passes the URL to the detection engine.
4. The detection engine normalizes the URL (IDN → punycode, lowercase host, default ports removed, `userinfo` flagged) and runs its rules. Each rule returns zero or more `Signal`s with an id, a description, the evidence, and a weight.
5. If you've turned intel on, the intel adapter is asked about the **registered domain only**. A failure or timeout counts as `unknown`.
6. The risk engine produces a `Finding`: verdict (`not_detected` / `unknown` / `suspicious`), severity, confidence, signals, limitations, and the rule-set version.
7. The finding is saved, unless the same address had the same result in the last 10 minutes. Before saving, the query string is reduced to parameter **names** only, not values, so tokens in URLs aren't stored.
8. The host replies to the extension with the verdict, severity, and a short reason. The extension shows a badge, or a warning if the result is `suspicious`.
9. Later, if AI is enabled and you ask for an explanation in the dashboard, the LLM adapter asks for an explanation. The explanation is checked against a schema and stored next to the finding. It never replaces the verdict.

## Data contracts (outline)

The full definitions are in [SCHEMAS.md](SCHEMAS.md).

```text
Signal       { id, title, evidence: dict, weight: float, rule_version }
Finding      { id, created_at, subject: {kind: "url"|"file", value_redacted, host, sha256},
               verdict: not_detected|unknown|suspicious,
               severity: none|low|medium|high, confidence: low|medium|high,
               signals: [Signal], intel: [IntelResult], limitations: [str],
               user_feedback: none|benign|incorrect }
IntelResult  { provider, indicator_sent, status: hit|miss|error|disabled, fetched_at }
Explanation  { finding_id, model, facts: [str], uncertainty: [str],
               recommendations: [str], generated_at }
ActionRequest{ id, finding_id, action: <allowlisted enum>, params, status:
               proposed|approved|declined|done|failed, decided_at }
```

## Trust boundaries

| ID | Boundary | What crosses it | Main control |
|---|---|---|---|
| TB1 | Browser → native host | URL, tab id, timestamp | Chrome's `allowed_origins`, schema validation, size limit |
| TB2 | Dashboard → local API | Settings, finding queries, action approvals | Loopback-only bind, token, Host check, schema validation |
| TB3 | Engine → local LLM | Structured finding (no page content) | Prompt template treats all fields as data; output schema check; model has no tools |
| TB4 | Engine → external intel | Registered domain | Off by default, consent screen, minimal indicator, timeouts |
| TB5 | Policy layer → operating system | Allowlisted action: today, only opening an official help page | Fixed allowlist, explicit confirmation, audit log |
| TB6 | Engine → disk | Findings, settings, cache, logs | Redaction before writing, file permissions, retention, delete-all |

Data comes in from the web (a URL can say anything), from the LLM (its output is untrusted text), and from intel providers (their responses are untrusted input too). Everything from those sources is validated and handled as data, never as instructions.

## What runs where, and with what privileges

- Everything runs as the normal logged-in user. No admin or root (NFR-3).
- Ollama is optional. If it isn't running, explanations are simply switched off (FR-L5).
- Nothing in Friday listens on a network interface other than loopback.

## File checks and the device checklist

- **Files.** The dashboard page reads the file you pick, and sends the engine its name, size, SHA-256 hash and first 64 bytes. The engine never opens files.
- **This computer.** The engine runs a handful of fixed, read-only macOS commands (such as `fdesetup status`) without a shell and without admin rights. The results are shown and not stored.

## Decided along the way

- **Dashboard:** a web page served by the engine (roadmap D2).
- **Intel provider:** Quad9. It needs no account or API key, and a DNS question can't carry more than a domain name. A domain counts as listed when Quad9's filtering server refuses it and its unfiltered server doesn't.
- **Installing the native host:** a JSON file on macOS and Linux. Windows needs a registry key, which hasn't been built.
