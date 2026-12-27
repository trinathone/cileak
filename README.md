# cileak

A pre-run, static audit that finds GitHub Actions workflows (and the scripts they call) where a secret reaches the network, the log, or an artifact.

## The pain point

On Dec 5, 2026 two compromised HashiCorp bot accounts pushed workflows to 12 repos. The workflows looked routine (docs-check, docs-link-check). They stole CI secrets and cloud identity tokens. Secrets left at least six repos, including the production release signing keys for Vault, Packer, and the AWS, Google, Azure, and HCP Terraform providers.

GitHub masks the exact value of a secret in job logs. It does not mask an encoded copy. The azurerm test printed an Azure certificate and password base64-encoded, and the packer workflow printed AWS keys hex-encoded. Masking never fired.

Source: Aikido, "Stolen HashiCorp release keys put Terraform and Vault users at risk" (https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk).

## The gap

zizmor is the thorough incumbent for workflow config shapes. Its audit list has 41 audits, and none of them match "exfil": nothing traces a named secret flowing to an external host, and nothing flags a secret that is encoded and then printed. It also audits definition files only, not the scripts those workflows call, and the payloads in the incident lived in scripts and test files.

cileak is pre-run and static. It reads the workflow files plus the scripts they call, before anything runs.

## What it checks

Four flow shapes, plus OIDC:

- **NETWORK**: a secret in a curl/wget/POST body, URL, or header sent to a non-GitHub host, including HTTP client calls in called scripts.
- **ENCODED-LOG**: a secret passed through an encoder (base64, hex, gzip, rev and similar) and then printed to the log.
- **WHOLE-DUMP**: `toJSON(secrets)` or an environment dump, in a step whose env holds secrets, that reaches a log or network sink.
- **ARTIFACT**: a secret or secret-bearing env dump written to a file that a later step uploads with `actions/upload-artifact`.
- **OIDC**: an OIDC token requested for an audience and then sent out.

Severity:

| Severity | Meaning |
| --- | --- |
| CRITICAL | whole-secrets dump to a network sink |
| HIGH | named secret to a network sink, or encoded secret to the log |
| MEDIUM | artifact route, or OIDC token sent out |

Findings are verdict-neutral. A finding says "secret reaches X, review it". It never says "malicious".

## Usage

```
python3 cileak.py scan [path] [--json] [--quiet] [--strict]
```

- `path`: repo to scan (default `.`)
- `--json`: print findings as JSON
- `--quiet`: print only the summary line
- `--strict`: exit 1 on any finding, not just HIGH or above

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | clean |
| 1 | findings at HIGH or above (or any finding with `--strict`) |
| 2 | usage or parse error |

## Requirements

Python 3.10+, standard library only. No network, no GitHub API, local repo only. Only secret names are ever printed, never values.

## Demos

### A routine-looking workflow that dumps every secret and requests OIDC tokens

```
python3 cileak.py scan fixtures/probe6404
```

```
== fixtures/probe6404/.github/workflows/probe.yml
CRITICAL fixtures/probe6404/.github/workflows/probe.yml:16 *ALL* -> 203.0.113.15: secret *ALL* reaches 203.0.113.15, review it
CRITICAL fixtures/probe6404/.github/workflows/probe.yml:16 GITHUB_TOKEN -> 203.0.113.15: secret GITHUB_TOKEN reaches 203.0.113.15, review it
MEDIUM fixtures/probe6404/.github/workflows/probe.yml:23 OIDC token -> 203.0.113.15 (OIDC token): secret OIDC token (audience vault) reaches 203.0.113.15 (OIDC token), review it
MEDIUM fixtures/probe6404/.github/workflows/probe.yml:24 OIDC token -> 203.0.113.15 (OIDC token): secret OIDC token (audience packer) reaches 203.0.113.15 (OIDC token), review it
MEDIUM fixtures/probe6404/.github/workflows/probe.yml:25 OIDC token -> 203.0.113.15 (OIDC token): secret OIDC token (audience aws) reaches 203.0.113.15 (OIDC token), review it
MEDIUM fixtures/probe6404/.github/workflows/probe.yml:26 OIDC token -> 203.0.113.15 (OIDC token): secret OIDC token (audience gcp) reaches 203.0.113.15 (OIDC token), review it
cileak: 1 workflow(s) scanned, 6 finding(s) (CRITICAL 2, HIGH 0, MEDIUM 4, LOW 0)
```

Exit code 1. The host is 203.0.113.15, a documentation address (TEST-NET-3).

### Encoded secrets in the log

```
python3 cileak.py scan fixtures/encoded-log
```

```
== fixtures/encoded-log/.github/workflows/encoded.yml
HIGH fixtures/encoded-log/.github/workflows/encoded.yml:13 AWS_KEY -> log (hex-encoded): secret AWS_KEY reaches log (hex-encoded), review it
HIGH fixtures/encoded-log/.github/workflows/encoded.yml:15 AWS_SECRET -> log (base64-encoded): secret AWS_SECRET reaches log (base64-encoded), review it
cileak: 1 workflow(s) scanned, 2 finding(s) (CRITICAL 0, HIGH 2, MEDIUM 0, LOW 0)
```

Exit code 1.

### A clean workflow

```
python3 cileak.py scan fixtures/clean
```

```
cileak: 1 workflow(s) scanned, 0 finding(s) (CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0)
```

Exit code 0.

## Fixtures

All secret values in fixtures are fake.

- `fixtures/probe6404`: toJSON(secrets) and the GitHub token POSTed to an outside host, plus OIDC tokens for four audiences. Exit 1.
- `fixtures/encoded-log`: AWS-style keys hex-encoded and a secret base64-encoded to the log. Exit 1.
- `fixtures/called-script`: a run step calls a script that POSTs a secret-bound env var, and a `go test` step whose test file reads a secret and POSTs it. Exit 1.
- `fixtures/artifact`: an env dump redirected to a file and uploaded with `actions/upload-artifact`. Exit 0 with 1 MEDIUM finding.
- `fixtures/clean`: secrets used only for a registry login or a trusted action. Exit 0.
- `fixtures/benign-encoder`: base64 of a non-secret string (a commit SHA). Exit 0.
- `fixtures/tojson-count`: `toJSON(secrets)` used only to count keys, with no sink. Exit 0.

## Tests

```
python3 -m unittest discover -s tests
```

105 tests.

## Limits

- The YAML reader is a scoped subset parser. No anchors or aliases, no flow mappings beyond simple ones, no multi-document files. Block scalars `|` and `|-` are supported.
- Taint is tracked line by line and per variable. A payload that assembles a secret into a dict on one line and posts it from a helper function on another line is not traced. The heredoc-Python shape from the HashiCorp incident needs data-flow analysis that cileak does not do yet.
- A plain print of an OIDC token to the log is out of scope for Day 1.
- No GitHub API and no auto-fix.

## Related

- [envreach](https://github.com/trinathone/envreach): joins workflow triggers to deployment environment protection rules, so an environment with no branch rule or reviewers cannot be reached from a throwaway branch.
- [gateword](https://github.com/trinathone/gateword): finds workflow authorization gates keyed on attacker-controlled words.
- [laneclash](https://github.com/trinathone/laneclash): finds GitHub Actions concurrency groups that cancel each other across workflows.
- [runchain](https://github.com/trinathone/runchain): joins a workflow_run consumer to the workflow that feeds it and flags artifact values steering a checkout or shell in a job that holds secrets.

## License

MIT
