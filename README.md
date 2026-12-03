# agentic-invoice-clerk

A security gateway between an untrusted AI agent and a business system, shown by an agent that turns supplier invoices into draft bills.

**Personal project. Synthetic data only. Runs locally with Docker Compose. Not production software.**

The agent reads invoices and proposes drafts. It cannot pay, change bank details, delete records or post a bill. Every tool call passes a deny-by-default policy, risky actions wait for a person, sensitive values are masked before a model sees them, and every decision goes into a hash-chained audit log.

How it works, why, and the measured results: [docs/OVERVIEW.md](docs/OVERVIEW.md).

## Requirements
- Linux, or Windows with WSL2
- Docker with Compose v2
- Python 3.12+, [uv](https://docs.astral.sh/uv/) and GNU make

## Quick start
```bash
git clone <this repo> && cd agentic-invoice-clerk
make install      # Python dependencies and pre-commit hooks
make env          # .env and secrets/ with random local values (never committed)
make up           # build and start everything; uses a fake model, no API keys needed
make e2e          # synthetic invoices end to end, checked against ground truth
make jobs         # what happened to each invoice
```

Approval console:
```bash
make console-user NAME=you     # asks for a password
# open http://localhost:8080
```

Stop with `make down` (keeps the data). `make help` lists every command.

## More things to try
| Command | What it does |
|---|---|
| `make attack` | A scripted hostile agent with a valid token tries forbidden actions; the ledger is compared before and after |
| `make attack-docs` | 24 prompt-injection invoices through the whole stack |
| `make netcheck` | Proves the agent's container cannot reach the ledger, the databases or the internet |
| `make verify-audit` | Checks the audit hash chain |
| `make kill-on REASON="test"` | Emergency stop for all agent actions (`make kill-off REASON="..."` to release) |
| `make check` | Lint, types and the test suite (needs Docker for the integration tests) |
| `make backup`, `make restore-test` | Encrypted backup, and a restore into a throwaway database |

## Real models (optional)
1. Put your own keys in `.env`: `GROQ_API_KEY` and/or `GEMINI_API_KEY` (both have free tiers).
2. Set `AGENT_MODEL=router` in `.env`, then run `make up`.

Masked invoice text is then sent to those providers. The data here is synthetic; do not feed it real invoices.

## Status
Built as a portfolio project. Known gaps are listed in [docs/OVERVIEW.md](docs/OVERVIEW.md#limitations).

## License
MIT, see [LICENSE](LICENSE).
