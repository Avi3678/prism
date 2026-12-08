# Open-source engines Snare should run instead of writing its own (checked 2026-11-11)

Rule: run each engine unmodified as a separate process (CLI or container) and read its JSON output. Snare writes the
glue, the agent awareness and the plain-English layer. Licences and stars are from GitHub on the date above.

| Need | Engine | Licence | Stars | Status in Snare | How Snare uses it |
|---|---|---|---|---|---|
| Dependencies | OSV-Scanner (Google) | Apache-2.0 | 11.5k | In use | Code check |
| Secrets | gitleaks | MIT | 30.9k | In use | Code check, masked output |
| Config, IaC, containers | Trivy (Aqua) | Apache-2.0 | 39.2k | In use | Code check |
| Code patterns (SAST) | Opengrep + Semgrep community rules | LGPL-2.1 engine; rules under the Semgrep Rules licence | 3.3k | Next | Add to the code check; house rules can become Opengrep rules |
| Supabase database rules | splinter (Supabase's own linter) | PostgreSQL | 0.3k | Next | Snare Data: RLS off, exposed tables, insecure functions |
| Crawl of single-page routes and JavaScript addresses | katana (ProjectDiscovery) | MIT | 17.9k | In use (opt-in `spider` lane) | `katana -u <url> -jc -jsonl` signed in as account A; same-origin GET paths become crawl start paths. Run unmodified, never bundled; no code adapted |
| Templated live checks | Nuclei (ProjectDiscovery) | MIT | 32.8k | Sub-project 2 | Fast known-issue checks before the deep scan |
| API fuzzing | Schemathesis | MIT | 3.8k | In use (opt-in `api` lane) | `schemathesis run <spec> --url <url>` with A and B as Web Fuzzing Commons users and `object_level_authorization`; JSON report and VCR cassette read; access failures replayed as accounts A and B. Run unmodified, never bundled; no code adapted |
| Load testing | k6 (Grafana) | AGPL-3.0 | 32.3k | Sub-project 2 | Snare Load: unmodified binary in a disposable container; AI writes the script |
| AI feature red team | promptfoo; garak (NVIDIA) | MIT; Apache-2.0 | 27.1k; 10k | Later | Red-team the customer's own AI features |
| Masking personal data in proof | Presidio | MIT | 11.8k | Later | Mask responses before storing proof snippets |
| Agent code attribution | git-ai | Apache-2.0 | 3k | Next | Read git-ai notes as another detection signal, next to the Snare plugin |
| One set of rules for every agent | Ruler | MIT | 3k | Later | Write Snare house rules into CLAUDE.md, Cursor and Codex rules files |
| Agent-run security audit | Cloudflare security-audit-skill | MIT | 70.5k | Next | Its finding schema (confirmed, needs validation, rejected) and attack-class prompts for the AI layer and the plugin |
| SBOM and image scans | Syft, Grype (Anchore) | Apache-2.0 | 9.9k, 13.2k | Later | Containers asset |

Avoid: TruffleHog (AGPL, overlaps gitleaks), k6 Studio (AGPL desktop app, not needed).
