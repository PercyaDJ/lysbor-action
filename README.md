# Lysbor SBOM and CVE scan

GitHub Action that generates a CycloneDX SBOM of your repository or container image at every build and sends it to [Lysbor](https://lysbor.com/en). Lysbor then checks it every night, or more often depending on the plan, and alerts you only about what is new. Updates are ranked by the risk they remove.

It is built for small teams that ship software, connected devices or firmware and need to keep an inventory for the **Cyber Resilience Act** or **NIS2**.

**Before you start:** the action needs a Lysbor account (14-day free trial, no card). The application is in French for now. To see a result first, [check one lockfile for free](https://lysbor.com/en/check), in English and without an account.

## Usage

```yaml
name: sbom
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  lysbor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: PercyaDJ/lysbor-action@v1
        with:
          api-key: ${{ secrets.LYSBOR_API_KEY }}
          project: ${{ vars.LYSBOR_PROJECT }}
          fail-on: critical
```

Create the API key and the project in Lysbor. Store the key as a repository secret and the project id as a repository variable.

## Inputs

| Input | Default | Purpose |
|---|---|---|
| `api-key` | required | Lysbor API key |
| `project` | required | Lysbor project id |
| `target` | `.` | directory, container image, SBOM or lockfile |
| `fail-on` | `none` | fail the job when an open finding reaches `critical`, `high`, `medium` or `low` |
| `sast` | `false` | also run Semgrep |
| `trivy` | `false` | also run Trivy for misconfigurations and secrets |
| `sarif` | empty | path of an existing SARIF report to send |
| `include-dev` | `true` | include npm, yarn and pnpm development dependencies |
| `semgrep-config` | `p/default` | Semgrep rules |
| `syft-version`, `trivy-version` | pinned | scanner versions |
| `url` | `https://lysbor.com` | Lysbor URL |

## What is sent

The SBOM, which lists package names and versions, and the SARIF reports if you turn them on. SARIF reports can contain file paths and short code excerpts. Your source code is not uploaded as such.

Scanners are downloaded from their published release archives and verified with SHA-256.

## Limits

Lysbor helps you keep an inventory and follow vulnerabilities. It does not certify your product and does not file any report with an authority for you.

## License

Proprietary. Free to run with a Lysbor account, trial included. Copying it into another product, reselling or redistributing it is not allowed. See [LICENSE](LICENSE).

Questions: contact@norkenix.com
