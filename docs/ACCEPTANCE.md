# Friday: Acceptance Check for 0.1.0

The criteria are in [REQUIREMENTS.md](REQUIREMENTS.md#7-mvp-acceptance-criteria). Checked on macOS 27.2 (Apple Silicon).

| | Shown by |
|---|---|
| AC-1 | Run by hand in Chrome for Testing 159 with the built extension and host: results in 0.05 to 0.35 s. No network use: `test_no_network_with_the_defaults` |
| AC-2 | `test_detection_rules.py`, `test_detection_url.py` |
| AC-3 | `test_contracts_findings.py`, `test_risk.py`. There's no "malicious" verdict |
| AC-4 | `test_api.py`: token, host, origin, content type, size and malformed bodies, and `test_only_loopback_can_be_bound` |
| AC-5 | `test_explanations` |
| AC-6 | `test_ai.py`: injected text never reaches the model, and bad answers are thrown away |
| AC-7 | `test_intel.py`, `test_pipeline.py`. Also run by hand against the real Quad9 |
| AC-8 | `test_export_and_delete_all`, `test_storage_retention.py` |
| AC-9 | `test_marked_as_fine_stops_alerts_but_not_checks`, `test_policy.py` |
| AC-10 | The CI workflow |
| AC-11 | The docs in this folder |

## Not tested

- **Windows.** The host installer refuses to run there.
- **Linux**, beyond the automated tests in CI.
- **Other Chromium browsers** such as Edge or Brave.
- **Screen readers.** The dashboard uses standard controls and works with a keyboard, but hasn't been tried with one.
