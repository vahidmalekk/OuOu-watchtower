
## baseline — 2026-12-17 01:33 UTC

Go go1.27.4, 4 CPU visible to the test, PostgreSQL in a throwaway container. Requests are sent one after the other over loopback HTTP to an API instance in the test process (race detector off).

### 1000 hosts

Rows: 1750 assets (hosts, DNS records), 800 host profiles, 5000 observations, 3000 events, 100 findings, 200 scans, 4000 tool runs, 200 deliveries. Database size 16 MB. Filled in 2.213s.

| Request | Status | Avg ms | P50 ms | P95 ms | P99 ms | Max ms | Queries | DB ms | Response KB | Go heap KB |
|---|---|---|---|---|---|---|---|---|---|---|
| Overview (dashboard) | 200 | 50.6 | 49.9 | 66.0 | 67.5 | 67.5 | 18 | 31.1 | 23 | 318 |
| Project list | 200 | 36.4 | 35.2 | 45.5 | 48.2 | 48.2 | 24 | 12.8 | 5 | 104 |
| Project detail | 200 | 10.8 | 10.9 | 12.8 | 15.4 | 15.4 | 10 | 2.7 | 1 | 45 |
| Assets, first page, all projects | 200 | 13.6 | 12.8 | 17.0 | 17.0 | 17.0 | 5 | 3.6 | 28 | 247 |
| Assets, first page, one project | 200 | 20.1 | 17.2 | 29.0 | 39.9 | 39.9 | 5 | 6.7 | 28 | 262 |
| Assets, last page (offset 950) | 200 | 37.8 | 36.8 | 49.2 | 52.9 | 52.9 | 5 | 27.4 | 39 | 300 |
| Assets, search by part of a name | 200 | 29.7 | 28.0 | 44.3 | 49.1 | 49.1 | 5 | 18.7 | 11 | 124 |
| Assets, filter by service | 200 | 20.8 | 20.9 | 23.7 | 25.0 | 25.0 | 5 | 9.1 | 44 | 348 |
| Assets, filter by open port | 200 | 21.6 | 20.6 | 28.0 | 28.1 | 28.1 | 5 | 9.8 | 44 | 339 |
| Assets, filter by HTTP status | 200 | 18.5 | 18.5 | 28.3 | 31.3 | 31.3 | 5 | 8.3 | 43 | 308 |
| Asset export (CSV), one project | 200 | 26.6 | 29.2 | 36.0 | 36.0 | 36.0 | 5 | 16.7 | 51 | 1246 |
| Services list for the filter | 200 | 23.5 | 21.7 | 29.0 | 31.7 | 31.7 | 4 | 18.0 | 0 | 23 |
| Events, first page | 200 | 15.1 | 9.8 | 16.2 | 128.6 | 128.6 | 5 | 2.3 | 23 | 204 |
| Events, deep page (offset 950) | 200 | 26.2 | 24.8 | 33.5 | 37.5 | 37.5 | 5 | 17.4 | 23 | 192 |
| Alerts, first page | 200 | 44.5 | 46.1 | 55.6 | 56.6 | 56.6 | 5 | 35.6 | 26 | 204 |
| Vulnerabilities, first page | 200 | 8.3 | 7.9 | 13.2 | 14.2 | 14.2 | 5 | 2.4 | 32 | 281 |
| Vulnerability report of a project | 200 | 19.3 | 20.5 | 21.6 | 21.6 | 21.6 | 10 | 8.0 | 40 | 367 |
| Scans, first page | 200 | 19.4 | 18.3 | 27.5 | 28.1 | 28.1 | 5 | 13.0 | 24 | 179 |
| Tools | 200 | 38.0 | 36.5 | 47.3 | 50.8 | 50.8 | 24 | 21.5 | 37 | 165 |

State saved before a scan of one project (200 of the 1000 hosts): 530 rows, 0.4 MB, saved in 106ms; put back after 500 changed host profiles in 259ms.

### 10000 hosts

Rows: 17500 assets (hosts, DNS records), 8000 host profiles, 50000 observations, 30000 events, 1000 findings, 200 scans, 4000 tool runs, 200 deliveries. Database size 55 MB. Filled in 21.399s.

| Request | Status | Avg ms | P50 ms | P95 ms | P99 ms | Max ms | Queries | DB ms | Response KB | Go heap KB |
|---|---|---|---|---|---|---|---|---|---|---|
| Overview (dashboard) | 200 | 226.0 | 222.8 | 298.0 | 332.0 | 332.0 | 18 | 207.2 | 23 | 334 |
| Project list | 200 | 97.2 | 92.9 | 160.0 | 191.3 | 191.3 | 24 | 73.0 | 5 | 104 |
| Project detail | 200 | 26.7 | 26.4 | 31.4 | 34.2 | 34.2 | 10 | 16.6 | 1 | 45 |
| Assets, first page, all projects | 200 | 20.5 | 20.7 | 26.7 | 28.0 | 28.0 | 5 | 8.9 | 28 | 249 |
| Assets, first page, one project | 200 | 29.8 | 26.2 | 51.6 | 61.3 | 61.3 | 5 | 22.5 | 28 | 242 |
| Assets, last page (offset 9950) | 200 | 558.8 | 537.6 | 702.6 | 842.0 | 842.0 | 5 | 548.9 | 40 | 298 |
| Assets, search by part of a name | 200 | 111.7 | 88.4 | 169.4 | 191.1 | 191.1 | 5 | 101.5 | 27 | 244 |
| Assets, filter by service | 200 | 68.1 | 65.2 | 95.4 | 97.4 | 97.4 | 5 | 56.8 | 44 | 302 |
| Assets, filter by open port | 200 | 62.5 | 56.0 | 120.7 | 123.8 | 123.8 | 5 | 51.5 | 44 | 302 |
| Assets, filter by HTTP status | 200 | 67.6 | 66.5 | 87.5 | 97.2 | 97.2 | 5 | 57.2 | 43 | 308 |
| Asset export (CSV), one project | 200 | 253.1 | 240.6 | 297.6 | 297.6 | 297.6 | 8 | 204.4 | 511 | 11716 |
| Services list for the filter | 200 | 108.4 | 113.4 | 137.8 | 140.4 | 140.4 | 4 | 103.0 | 0 | 24 |
| Events, first page | 200 | 18.4 | 18.1 | 22.4 | 24.9 | 24.9 | 5 | 9.6 | 24 | 199 |
| Events, deep page (offset 9950) | 200 | 162.5 | 122.7 | 358.9 | 376.7 | 376.7 | 5 | 153.8 | 24 | 192 |
| Alerts, first page | 200 | 65.5 | 64.7 | 92.1 | 104.0 | 104.0 | 5 | 52.1 | 26 | 193 |
| Vulnerabilities, first page | 200 | 24.1 | 23.0 | 34.5 | 36.4 | 36.4 | 5 | 16.4 | 32 | 275 |
| Vulnerability report of a project | 200 | 59.9 | 61.5 | 68.3 | 68.3 | 68.3 | 10 | 31.2 | 392 | 4073 |
| Scans, first page | 200 | 20.3 | 19.3 | 32.3 | 33.1 | 33.1 | 5 | 13.2 | 24 | 189 |
| Tools | 200 | 33.7 | 33.7 | 37.3 | 40.0 | 40.0 | 24 | 17.8 | 37 | 165 |

State saved before a scan of one project (2000 of the 10000 hosts): 5300 rows, 3.6 MB, saved in 568ms; put back after 500 changed host profiles in 1.582s.

### 100000 hosts

Rows: 175000 assets (hosts, DNS records), 80000 host profiles, 500000 observations, 300000 events, 10000 findings, 200 scans, 4000 tool runs, 200 deliveries. Database size 440 MB. Filled in 3m33.386s.

| Request | Status | Avg ms | P50 ms | P95 ms | P99 ms | Max ms | Queries | DB ms | Response KB | Go heap KB |
|---|---|---|---|---|---|---|---|---|---|---|
| Overview (dashboard) | 200 | 1263.1 | 1258.4 | 1426.1 | 1522.6 | 1522.6 | 18 | 1237.6 | 14 | 223 |
| Project list | 200 | 375.6 | 369.1 | 454.2 | 473.8 | 473.8 | 24 | 340.3 | 5 | 102 |
| Project detail | 200 | 83.9 | 86.6 | 109.0 | 118.4 | 118.4 | 10 | 71.6 | 1 | 45 |
| Assets, first page, all projects | 200 | 50.3 | 50.1 | 78.2 | 82.2 | 82.2 | 5 | 38.9 | 28 | 242 |
| Assets, first page, one project | 200 | 17.2 | 16.9 | 23.1 | 27.8 | 27.8 | 5 | 8.2 | 28 | 242 |
| Assets, last page (offset 99950) | 200 | 626.9 | 624.2 | 762.0 | 779.4 | 779.4 | 5 | 609.6 | 40 | 313 |
| Assets, search by part of a name | 200 | 424.9 | 424.2 | 527.3 | 532.9 | 532.9 | 5 | 413.5 | 28 | 245 |
| Assets, filter by service | 200 | 148.6 | 148.1 | 194.2 | 210.8 | 210.8 | 5 | 136.8 | 44 | 302 |
| Assets, filter by open port | 200 | 153.1 | 150.5 | 199.8 | 255.0 | 255.0 | 5 | 140.2 | 44 | 330 |
| Assets, filter by HTTP status | 200 | 170.0 | 177.7 | 205.5 | 208.3 | 208.3 | 5 | 158.1 | 43 | 308 |
| Asset export (CSV), one project | 200 | 2755.6 | 2755.4 | 2916.4 | 2916.4 | 2916.4 | 40 | 2385.8 | 4565 | 112954 |
| Services list for the filter | 200 | 259.9 | 269.1 | 305.6 | 332.4 | 332.4 | 4 | 255.0 | 0 | 24 |
| Events, first page | 200 | 124.0 | 120.2 | 148.8 | 165.5 | 165.5 | 5 | 114.5 | 24 | 196 |
| Events, deep page (offset 99950) | 200 | 661.4 | 669.0 | 727.7 | 771.9 | 771.9 | 5 | 649.9 | 24 | 212 |
| Alerts, first page | 200 | 207.6 | 204.1 | 253.5 | 313.7 | 313.7 | 5 | 195.2 | 26 | 193 |
| Vulnerabilities, first page | 200 | 129.9 | 129.8 | 193.9 | 207.8 | 207.8 | 5 | 121.8 | 32 | 273 |
| Vulnerability report of a project | 200 | 670.4 | 693.2 | 755.5 | 755.5 | 755.5 | 10 | 405.5 | 4696 | 72517 |
| Scans, first page | 200 | 10.1 | 9.7 | 13.0 | 14.2 | 14.2 | 5 | 4.4 | 24 | 184 |
| Tools | 200 | 26.9 | 27.8 | 35.5 | 37.1 | 37.1 | 24 | 13.3 | 37 | 165 |

State saved before a scan of one project (20000 of the 100000 hosts): 45000 rows, 23.8 MB, saved in 3.932s; put back after 500 changed host profiles in 3.616s.

## with migration 0023 — 2026-12-17 01:41 UTC

Go go1.27.4, 4 CPU visible to the test, PostgreSQL in a throwaway container. Requests are sent one after the other over loopback HTTP to an API instance in the test process (race detector off).

### 1000 hosts

Rows: 1750 assets (hosts, DNS records), 800 host profiles, 5000 observations, 3000 events, 100 findings, 200 scans, 4000 tool runs, 200 deliveries. Database size 18 MB. Filled in 3.101s.

| Request | Status | Avg ms | P50 ms | P95 ms | P99 ms | Max ms | Queries | DB ms | Response KB | Go heap KB |
|---|---|---|---|---|---|---|---|---|---|---|
| Overview (dashboard) | 200 | 50.1 | 48.6 | 68.2 | 87.1 | 87.1 | 18 | 30.7 | 23 | 317 |
| Project list | 200 | 30.1 | 29.3 | 41.5 | 41.8 | 41.8 | 24 | 9.9 | 5 | 104 |
| Project detail | 200 | 13.1 | 12.8 | 16.6 | 20.0 | 20.0 | 10 | 3.2 | 1 | 45 |
| Assets, first page, all projects | 200 | 14.8 | 14.8 | 17.5 | 18.2 | 18.2 | 5 | 3.6 | 28 | 250 |
| Assets, first page, one project | 200 | 16.6 | 16.2 | 20.3 | 23.2 | 23.2 | 5 | 5.8 | 28 | 252 |
| Assets, last page (offset 950) | 200 | 39.8 | 37.6 | 51.5 | 52.7 | 52.7 | 5 | 29.1 | 39 | 323 |
| Assets, search by part of a name | 200 | 23.9 | 23.6 | 30.3 | 34.3 | 34.3 | 5 | 14.9 | 11 | 124 |
| Assets, filter by service | 200 | 21.1 | 19.1 | 28.1 | 35.2 | 35.2 | 5 | 9.1 | 44 | 322 |
| Assets, filter by open port | 200 | 14.4 | 14.4 | 20.7 | 22.2 | 22.2 | 5 | 6.5 | 44 | 339 |
| Assets, filter by HTTP status | 200 | 15.0 | 14.9 | 20.8 | 22.2 | 22.2 | 5 | 6.6 | 43 | 353 |
| Asset export (CSV), one project | 200 | 25.8 | 25.0 | 31.5 | 31.5 | 31.5 | 5 | 15.9 | 51 | 1230 |
| Services list for the filter | 200 | 18.3 | 18.8 | 22.0 | 22.1 | 22.1 | 4 | 13.5 | 0 | 24 |
| Events, first page | 200 | 9.8 | 9.7 | 11.9 | 12.1 | 12.1 | 5 | 2.0 | 23 | 201 |
| Events, deep page (offset 950) | 200 | 23.4 | 23.0 | 27.9 | 29.5 | 29.5 | 5 | 14.8 | 23 | 192 |
| Alerts, first page | 200 | 34.6 | 33.3 | 42.7 | 52.1 | 52.1 | 5 | 25.1 | 26 | 199 |
| Vulnerabilities, first page | 200 | 12.1 | 9.3 | 23.6 | 38.6 | 38.6 | 5 | 3.2 | 32 | 293 |
| Vulnerability report of a project | 200 | 17.9 | 17.5 | 23.5 | 23.5 | 23.5 | 10 | 6.3 | 40 | 348 |
| Scans, first page | 200 | 14.5 | 12.3 | 23.7 | 31.0 | 31.0 | 5 | 8.7 | 24 | 179 |
| Tools | 200 | 28.1 | 28.0 | 43.0 | 44.6 | 44.6 | 24 | 14.6 | 37 | 166 |

State saved before a scan of one project (200 of the 1000 hosts): 530 rows, 0.4 MB, saved in 113ms; put back after 500 changed host profiles in 220ms.

### 10000 hosts

Rows: 17500 assets (hosts, DNS records), 8000 host profiles, 50000 observations, 30000 events, 1000 findings, 200 scans, 4000 tool runs, 200 deliveries. Database size 65 MB. Filled in 21.355s.

| Request | Status | Avg ms | P50 ms | P95 ms | P99 ms | Max ms | Queries | DB ms | Response KB | Go heap KB |
|---|---|---|---|---|---|---|---|---|---|---|
| Overview (dashboard) | 200 | 215.6 | 236.3 | 290.4 | 297.7 | 297.7 | 18 | 194.9 | 23 | 322 |
| Project list | 200 | 97.4 | 95.3 | 116.5 | 133.8 | 133.8 | 24 | 71.7 | 5 | 104 |
| Project detail | 200 | 26.2 | 26.9 | 30.0 | 32.0 | 32.0 | 10 | 15.8 | 1 | 45 |
| Assets, first page, all projects | 200 | 16.8 | 17.2 | 22.5 | 22.7 | 22.7 | 5 | 6.9 | 28 | 246 |
| Assets, first page, one project | 200 | 13.7 | 13.6 | 16.7 | 19.1 | 19.1 | 5 | 4.3 | 28 | 242 |
| Assets, last page (offset 9950) | 200 | 622.8 | 624.9 | 713.7 | 782.2 | 782.2 | 5 | 609.0 | 40 | 290 |
| Assets, search by part of a name | 200 | 134.8 | 152.0 | 178.6 | 200.9 | 200.9 | 5 | 122.3 | 27 | 244 |
| Assets, filter by service | 200 | 60.4 | 55.9 | 97.2 | 98.4 | 98.4 | 5 | 48.3 | 44 | 304 |
| Assets, filter by open port | 200 | 71.0 | 69.6 | 82.3 | 93.1 | 93.1 | 5 | 58.5 | 44 | 302 |
| Assets, filter by HTTP status | 200 | 66.5 | 69.1 | 99.6 | 120.8 | 120.8 | 5 | 55.8 | 43 | 344 |
| Asset export (CSV), one project | 200 | 198.2 | 196.8 | 222.7 | 222.7 | 222.7 | 8 | 164.0 | 511 | 11708 |
| Services list for the filter | 200 | 114.4 | 123.4 | 163.0 | 172.8 | 172.8 | 4 | 109.4 | 0 | 27 |
| Events, first page | 200 | 12.6 | 10.9 | 19.9 | 20.3 | 20.3 | 5 | 6.5 | 24 | 200 |
| Events, deep page (offset 9950) | 200 | 185.2 | 204.2 | 294.1 | 337.4 | 337.4 | 5 | 176.0 | 24 | 192 |
| Alerts, first page | 200 | 167.5 | 138.8 | 282.5 | 288.6 | 288.6 | 5 | 158.6 | 26 | 193 |
| Vulnerabilities, first page | 200 | 17.8 | 15.6 | 27.5 | 31.8 | 31.8 | 5 | 11.8 | 32 | 289 |
| Vulnerability report of a project | 200 | 67.7 | 69.1 | 76.8 | 76.8 | 76.8 | 10 | 34.4 | 392 | 4270 |
| Scans, first page | 200 | 20.3 | 19.5 | 28.2 | 28.4 | 28.4 | 5 | 13.4 | 24 | 190 |
| Tools | 200 | 34.3 | 35.4 | 44.5 | 45.1 | 45.1 | 24 | 19.0 | 37 | 167 |

State saved before a scan of one project (2000 of the 10000 hosts): 5300 rows, 3.6 MB, saved in 654ms; put back after 500 changed host profiles in 1.341s.

### 100000 hosts

Rows: 175000 assets (hosts, DNS records), 80000 host profiles, 500000 observations, 300000 events, 10000 findings, 200 scans, 4000 tool runs, 200 deliveries. Database size 504 MB. Filled in 3m33.425s.

| Request | Status | Avg ms | P50 ms | P95 ms | P99 ms | Max ms | Queries | DB ms | Response KB | Go heap KB |
|---|---|---|---|---|---|---|---|---|---|---|
| Overview (dashboard) | 200 | 1150.4 | 1132.6 | 1373.2 | 1430.0 | 1430.0 | 18 | 1127.6 | 14 | 223 |
| Project list | 200 | 397.7 | 389.3 | 468.4 | 499.0 | 499.0 | 24 | 361.4 | 5 | 102 |
| Project detail | 200 | 87.2 | 84.1 | 124.0 | 157.9 | 157.9 | 10 | 74.0 | 1 | 45 |
| Assets, first page, all projects | 200 | 46.3 | 45.4 | 55.4 | 63.7 | 63.7 | 5 | 34.6 | 28 | 250 |
| Assets, first page, one project | 200 | 22.3 | 22.6 | 27.2 | 28.8 | 28.8 | 5 | 10.2 | 28 | 242 |
| Assets, last page (offset 99950) | 200 | 613.0 | 600.7 | 749.3 | 787.9 | 787.9 | 5 | 594.2 | 40 | 300 |
| Assets, search by part of a name | 200 | 376.9 | 358.8 | 458.8 | 480.3 | 480.3 | 5 | 367.0 | 28 | 245 |
| Assets, filter by service | 200 | 152.9 | 154.2 | 202.9 | 205.6 | 205.6 | 5 | 140.3 | 44 | 330 |
| Assets, filter by open port | 200 | 152.2 | 149.7 | 189.1 | 222.7 | 222.7 | 5 | 138.5 | 44 | 302 |
| Assets, filter by HTTP status | 200 | 163.4 | 167.2 | 207.9 | 209.1 | 209.1 | 5 | 151.5 | 43 | 308 |
| Asset export (CSV), one project | 200 | 2583.5 | 2580.7 | 2667.1 | 2667.1 | 2667.1 | 40 | 2228.8 | 4565 | 112955 |
| Services list for the filter | 200 | 253.4 | 252.7 | 306.3 | 306.9 | 306.9 | 4 | 248.5 | 0 | 24 |
| Events, first page | 200 | 126.6 | 120.7 | 176.5 | 176.9 | 176.9 | 5 | 115.6 | 24 | 191 |
| Events, deep page (offset 99950) | 200 | 667.2 | 670.6 | 693.5 | 742.6 | 742.6 | 5 | 655.7 | 24 | 207 |
| Alerts, first page | 200 | 196.4 | 190.4 | 245.1 | 279.2 | 279.2 | 5 | 185.3 | 26 | 193 |
| Vulnerabilities, first page | 200 | 100.2 | 90.7 | 159.1 | 166.1 | 166.1 | 5 | 94.0 | 32 | 273 |
| Vulnerability report of a project | 200 | 610.8 | 617.8 | 713.5 | 713.5 | 713.5 | 10 | 391.7 | 4696 | 72510 |
| Scans, first page | 200 | 15.7 | 14.1 | 33.3 | 37.0 | 37.0 | 5 | 6.6 | 24 | 188 |
| Tools | 200 | 33.0 | 32.6 | 41.7 | 42.9 | 42.9 | 24 | 17.5 | 37 | 191 |

State saved before a scan of one project (20000 of the 100000 hosts): 45000 rows, 23.8 MB, saved in 3.527s; put back after 500 changed host profiles in 3.959s.
