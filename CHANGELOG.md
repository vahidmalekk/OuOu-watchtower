# Changelog

There are no releases yet. Until the first one this file lists what changed on `main` that a person
running an installation needs to know when they update. The full history, with what was verified
and what was not, is in [`docs/PROGRESS.md`](docs/PROGRESS.md).

## Unreleased — v1.0 hardening, first session (2026-12-17)

Schema version 23 (migration 0023). Take a backup before updating.

### Changed behaviour

- **A scan that cannot vouch for the project's state does not produce a result.** When a scan is
  interrupted and the state saved before it is gone or incomplete, the scan fails, changes nothing
  more, sends only that it failed, and the project's next scan sets a new starting point (it reports
  no changes). The scan's page and the API show this (`recovery`: `restored` or `lost`). A scan that
  cannot save the state before it does not start.
- **Decisions people made survive a restart.** An alert closed, or a finding triaged, while an
  interrupted scan waited to run again is carried over to the alert or finding the next run writes.
- **Cancelling a scan that waits to run again** puts the project back to the state before it.
- **Exports are complete or visibly failed.** More than 50,000 matching assets: the export is
  refused with the number. A failure part-way ends the download as broken. The audit log records the
  outcome and the number of rows after the export has ended.
- **Probes never contact an excluded or internal address**, also through a redirect or a fresh DNS
  answer (httpx and Nuclei enforce it). A host that did not resolve in a scan is not probed on its
  old address. A name server in the exclusions is not used. Guessing steps do not run when the
  wildcard check failed.
- **A finding is resolved only by checks that could have found it** (severity, template and address
  covered), and not while its host is not answering.
- Address changes read "also resolves to …" and "no longer resolves to …".
- Notifications and AI requests refuse reserved address ranges (documentation, 6to4, Teredo, …).

### Fixed

- A scan that ran again after an interruption counted every source twice.
- A run whose lease had expired could end or hand back the run of the same scan that took over.
- Saving a large project's state blocked lease renewal, so such scans were given up for ever.
- A cancel asked for while the scan's worker was gone was lost; the scan ran again in full.
- An incomplete DNS answer erased the host's stored addresses.
- A panic in a scan or a background job ended the whole worker.

## Engineering review of 2026-12-17 (branch review/overnight-2026-12-17)

Schema version 22 (migrations 0020 to 0022). Migrations only go forward: take a backup before
updating (`scripts/backup.sh`).

### Changed behaviour

- **A port is reported closed, and a site as no longer answering, after repeated misses**, not on the
  first scan that misses it: the project's "inactive after" number of scans in a row (default 3).
  Until then the port stays in the host's list. New ports and sites, and changed status codes, are
  still reported at once. A project set to "inactive after 1" behaves as before.
- **An interrupted scan starts again from the state before it.** Restarting or updating during a scan
  no longer produces missing or wrong change reports. A scan given up after its worker was lost
  leaves the project as it was before that scan, and the next scan reports what it finds.
- **TLD brute force adds fewer domains.** A found domain must be on exactly the same name servers as
  a domain a person entered; domains the tool added itself are not compared with; name servers that
  a registrar or parking service gives to everybody never count.
- **A hostname that resolves to an excluded address or range is no longer probed.**
- **Notifications are retried for about three hours** (twelve attempts) instead of seven and a half
  minutes.
- A host that moves back and forth between the same addresses is reported every time.
- A scan cancelled or interrupted while it is being prepared is no longer stored as failed.

### Added

- **Subdomain Center** as a subdomain source (off unless a project ticks it; not yet tried against
  the real service).
- `scripts/backup.sh` and `docs/operations.md`: backup, restore, upgrade, rollback, monitoring, logs.
- `scripts/bench.sh`: API measurements on synthetic data.

### Fixed

- The project form no longer rewrites "include subdomains" on every target when a project is saved.
- A short database interruption no longer cancels running scans; saving a scan's result is retried.
- Texts of findings with a NUL byte or cut inside a character no longer make the finding fail to
  store and later look "no longer reported".
- An unauthenticated client can no longer grow the API's memory through request-method labels.
- A notification is no longer discarded when its channel cannot be read for a moment or when a
  worker lacks the master key.
- Guessed subdomains under a zone that answers for any name are discarded also when only one or two
  were guessed there.
- The browser-test and lab scripts no longer overwrite the images of an installation on the same host.
