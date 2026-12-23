| Status   | Date       | Author(s)                                        |
|:---------|:-----------|:-------------------------------------------------|
| Accepted | 2026-12-04 | [@jha-pravin](https://github.com/jha-pravin)     |

## Context

Dependency-Track includes an OSS Index vulnerability analyzer in [oss-index]. That analyzer queries the batched compatibility endpoint (`/api/v3/component-report`). Sonatype now provides its primary component intelligence through the Sonatype Guide REST (Representational State Transfer) API (`https://api.guide.sonatype.com`).

Sonatype documented that `/api/v3/component-report` receives fewer data updates than the native Guide endpoint (`GET /components/vulnerabilities`). The compatibility endpoint omits expanded vulnerability findings, such as secondary expansion matches and consistent package casing results.

The native `/components/vulnerabilities` endpoint differs from `/api/v3/component-report` in several ways. It accepts one component Package URL (PURL) per HTTP request using offset-based pagination. It supports Bearer Personal Access Tokens alongside legacy HTTP Basic credentials. It also returns vulnerability summaries with numeric Common Vulnerability Scoring System (CVSS) scores instead of CVSS vector strings.

### Possible Solutions

#### Replace OSS Index analyzer in place

Switching [oss-index] to call `/components/vulnerabilities` would avoid maintaining two Sonatype analyzer modules. However, existing deployments often point OSS Index at custom mirrors or caching proxies that only implement `/api/v3/component-report`. Replacing the batched endpoint in place would break those setups and change throughput and API credit usage without an opt-in path.

#### Add a separate Sonatype Guide analyzer module

Adding a new module alongside OSS Index keeps existing custom-URL and caching-proxy configurations intact. Operators can adopt and evaluate Sonatype Guide independently. This separation also matches the Sonatype Guide product branding.

## Decision

We will add a new [sonatype-guide] analyzer module implementing the vulnerability analyzer extension point under the name `sonatype-guide`. The existing [oss-index] module remains unchanged.

The analyzer will behave as follows:

* Query `GET /components/vulnerabilities` per uncached component PURL using `offset` and `limit` pagination. Treat HTTP 404 responses as zero vulnerabilities and cache per-PURL results, including negative results.
* Support Bearer token authentication, optional legacy HTTP Basic authentication when a username is supplied, and unauthenticated requests when no credentials are configured.
* Map CVE identifiers to `NVD`, GitHub Advisory identifiers to `GITHUB`, and Sonatype advisories to `OSSINDEX`. Reusing `OSSINDEX` preserves existing alias correlation without database schema changes.
* Derive qualitative CycloneDX severities from the returned `sonatypeCvssSeverity` or `cvssSeverity` numeric scores without extra requests to `/vulnerabilities/{id}`. Skipping secondary lookups avoids per-vulnerability HTTP calls and extra API credit usage.

## Consequences

* Users can opt into complete Sonatype Guide vulnerability coverage. They can also run both Sonatype analyzers side by side without breaking existing proxy or custom-URL setups.
* Throughput for uncached components is lower than with OSS Index because `/components/vulnerabilities` is unbatched and requires at least one HTTP request per unique PURL.
* Because `/components/vulnerabilities` omits CVSS vector strings, Sonatype-only advisories receive qualitative severities rather than versioned CVSS vectors when NVD records are absent.

[oss-index]: ../../vuln-analysis/oss-index
[sonatype-guide]: ../../vuln-analysis/sonatype-guide
