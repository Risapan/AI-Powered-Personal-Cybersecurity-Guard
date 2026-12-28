# Friday

Friday is a personal security assistant that runs on your own machine. It looks at the links you open and other activity on your computer, and tells you in plain language when something looks off and why.

It's open source and built with privacy in mind. Your browsing data stays on your computer unless you choose to turn on an online lookup.

## Getting started

Friday is tested on macOS with Chrome. You'll need Python 3.12+ with [uv](https://docs.astral.sh/uv/), and Node.js 22+ to build the extension.

```sh
git clone https://github.com/Risapan/AI-Powered-Personal-Cybersecurity-Guard.git friday
cd friday/engine
uv sync
uv run friday ui                              # the dashboard
uv run friday check "https://example.com/"    # or one address in the terminal
```

To check pages as you open them, [install the Chrome extension](docs/EXTENSION.md#installing).

For explanations in plain words, install [Ollama](https://ollama.com), run `ollama pull qwen3:8b`, and turn on **AI explanations** in Settings.

## What it does

- **Checks addresses** for look-alike letters, hidden real destinations, raw IP addresses and other tricks.
- **Checks a file you pick** for common disguises, like a program named `invoice.pdf.exe`. It isn't a virus scan.
- **Shows this computer's own protection**: disk encryption, firewall and updates (macOS only, read-only).
- **Looks up a domain's reputation**, if you turn that on.
- **Explains results** with an AI model on your own computer, if you turn that on.

> **Please note:** no security tool can promise you're safe. Friday is meant to sit alongside your operating system's built-in protection and a good antivirus, not replace them.

## How it's meant to work

- **It stays local.** Nothing is sent anywhere unless you switch that feature on yourself.
- **Rules decide, AI explains.** Friday's checks are plain rules you can read. An optional local AI model can explain a result in everyday words, but it never makes the call.
- **You stay in control.** Friday won't delete, block, or change anything on your system without asking you first.
- **It's honest about uncertainty.** If Friday doesn't know, it says "unknown", never "safe".

## Docs

- [Requirements](docs/REQUIREMENTS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Data contracts](docs/SCHEMAS.md)
- [Local storage](docs/STORAGE.md)
- [URL checks](docs/DETECTION.md)
- [Risk scoring](docs/RISK_SCORING.md)
- [Chrome extension](docs/EXTENSION.md)
- [Privacy](docs/PRIVACY.md)
- [Acceptance check](docs/ACCEPTANCE.md)
- [Roadmap](docs/PROJECT_PLAN.md)
- [Contributing](CONTRIBUTING.md)

## License

[Apache License 2.0](LICENSE)
