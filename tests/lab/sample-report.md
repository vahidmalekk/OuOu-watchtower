# Vulnerability assessment report — Vuln Lab

Generated 2026-12-07 21:29 UTC by Watchtower.

Last assessment: 2026-12-07 21:29 UTC (completed), Nuclei 3.11.1.

> 15 host(s), 30 web address(es) checked with templates v10.5.4 (227465 requests). Not checked: 2 does not answer HTTP.

## Summary

| Severity | Open |
|---|---|
| critical | 1 |
| high | 6 |
| medium | 2 |
| low | 1 |
| info | 0 |

Accepted risk: 0 · False positive: 0 · No longer found: 0

## Coverage

17 in-scope hostnames: 15 checked, 0 interrupted, 2 skipped, 0 not assessed.

- 2: does not answer HTTP

Template policy (project): severities [critical high low medium unknown]; required tags [config exposure lfi rce]; excluded tags [dos fuzz intrusive]; 0 templates disabled individually.

## Findings by host

### thinkphp.vulnlab.test

| Severity | Finding | Template | Where | Status | First seen | Last seen | Templates |
|---|---|---|---|---|---|---|---|
| critical | ThinkPHP 5.0.23 - Remote Code Execution | `thinkphp-5023-rce` | http://thinkphp.vulnlab.test/index.php?s=captcha | open | 2026-12-07 | 2026-12-07 | v10.5.4 |
| high | ThinkPHP &lt; 3.2.4 - Remote Code Execution | `CVE-2019-9082` | http://thinkphp.vulnlab.test/index.php?s=captcha | open | 2026-12-07 | 2026-12-07 | v10.5.4 |

### exposed.vulnlab.test

| Severity | Finding | Template | Where | Status | First seen | Last seen | Templates |
|---|---|---|---|---|---|---|---|
| high | Generic Env File Disclosure | `generic-env` | http://exposed.vulnlab.test/.env | open | 2026-12-07 | 2026-12-07 | v10.5.4 |
| high | Laravel - Sensitive Information Disclosure | `laravel-env` | http://exposed.vulnlab.test/.env | open | 2026-12-07 | 2026-12-07 | v10.5.4 |
| high | Codeigniter - .env File Discovery | `codeigniter-env` | http://exposed.vulnlab.test/.env | open | 2026-12-07 | 2026-12-07 | v10.5.4 |
| medium | Git Configuration - Detect | `git-config` | http://exposed.vulnlab.test/.git/config | open | 2026-12-07 | 2026-12-07 | v10.5.4 |

### grafana.vulnlab.test

| Severity | Finding | Template | Where | Status | First seen | Last seen | Templates |
|---|---|---|---|---|---|---|---|
| high | Grafana v8.x - Arbitrary File Read | `CVE-2021-43798` | http://grafana.vulnlab.test/public/plugins/annolist/../../../../../../../../../../../../../../../../../../etc/passwd | open | 2026-12-07 | 2026-12-07 | v10.5.4 |
| medium | Prometheus Metrics - Detect | `prometheus-metrics` | http://grafana.vulnlab.test/metrics | open | 2026-12-07 | 2026-12-07 | v10.5.4 |
| low | Grafana Metrics Endpoint - Information Disclosure | `grafana-metrics-exposure` | http://grafana.vulnlab.test/metrics | open | 2026-12-07 | 2026-12-07 | v10.5.4 |

### httpd.vulnlab.test

| Severity | Finding | Template | Where | Status | First seen | Last seen | Templates |
|---|---|---|---|---|---|---|---|
| high | Apache 2.4.49 - Path Traversal and Remote Code Execution | `CVE-2021-41773` | http://httpd.vulnlab.test/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/bin/sh | open | 2026-12-07 | 2026-12-07 | v10.5.4 |

## Hosts without findings

| Host | Assessment | Detail |
|---|---|---|
| broken.vulnlab.test | checked |  |
| clean.vulnlab.test | checked |  |
| denied.vulnlab.test | checked |  |
| flink.vulnlab.test | checked |  |
| mail.vulnlab.test | skipped | does not answer HTTP |
| missing.vulnlab.test | checked |  |
| moved.vulnlab.test | checked |  |
| moving.vulnlab.test | checked |  |
| ns1.vulnlab.test | skipped | does not answer HTTP |
| ok.vulnlab.test | checked |  |
| old.vulnlab.test | checked |  |
| vulnlab.test | checked |  |
| www.vulnlab.test | checked |  |

A finding is what a template matched; it is evidence, not proof of exploitability. Hosts that were not checked are listed so that the absence of findings is not mistaken for a clean result.
