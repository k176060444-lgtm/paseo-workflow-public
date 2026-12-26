# Paseo Workflow Controller

A local, commit-bound workflow for coordinating coding agents. The controller separates the people or agents writing a change from the ones reviewing it, runs the approved checks against an isolated Git checkout, and records which commit and evidence each decision used.

**This distribution is an offline reference edition.** The entry point does not connect to a model, a daemon, a chat account, or remote review machines. It contains actual controller and ledger code, not screenshots of a production deployment. Model replies in the demo are synthetic. Git operations, SQLite writes and the demo's Node tests are real.

## Run it

Use Node.js 24 and Git on your PATH. No package install, account, API key, daemon or network is required for these commands:

```sh
npm run inspect
npm run demo
npm run check
npm test
```

`inspect` validates the sample role assignment and reports the independent acceptance layers. The demo creates a temporary repository, changes a small canary script, records reviews and executes checks. It exercises a rejected plan followed by revision, a correction cycle, and local closure. Look for `CLOSED`, separate Gate A/B results, and zero real model dispatches. Temporary checkouts are discarded. Do not point the fixture at your working repository.

## What is implemented

- **Controller:** a bounded state machine separates planning, implementation, technical review, testing and process verification. A missing or ambiguous response need not be treated as a successful dispatch.
- **Evidence:** the SQLite store records dispatches, gate transitions, frozen inputs and evidence digests. Review material and test receipts refer to exact Git commits.
- **Roles:** each role has its own permission policy. Independent spec and quality reviewers do not receive one another's findings during the first review.
- **Acceptance:** Gate A reviews the implementation. Gate B binds smoke, canary and regression checks to the final candidate. The offline end-to-end example uses local reviews; a separate suite exercises remote-review logic against synthetic node identities and a fake SDK.

## Layout

| Directory | Purpose |
| --- | --- |
| `src/` | Workflow orchestration, policies, storage, Git evidence, protocol and adapter modules |
| `examples/` | Synthetic intent and role matrix consumed by `inspect` |
| `config/` | Generic role instructions for the offline example |
| `tests/` | Offline controller, review protocol and approval-contract tests |
| `.github/workflows/` | A proposed public CI workflow for Node 24; no project credentials or model calls |

The public CLI accepts only `help`, `inspect` and `demo`. Live adapter implementations are included as integration references, **not as a supported turnkey deployment**. Operator-specific routing, bot integration, node inventory, trust material, release history and private evidence are deliberately not distributed. `reviewA` and `reviewB` are role aliases; they assert nothing about actual machine identity. See [scope and dependencies](docs/SCOPE.md).

[中文说明](README.zh-CN.md)

## License

Released under the [MIT License](LICENSE). The package remains marked private only to prevent accidental npm publication; this does not restrict the distribution of the source under MIT. Paseo and its SDK are separate upstream components; no vendor packages are included.
