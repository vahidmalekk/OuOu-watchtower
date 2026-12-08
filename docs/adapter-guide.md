# Adding a tool

A tool integration lives in `internal/tools` (description, settings, command line, output parser) and
is called from one step in `internal/discovery/runner.go`. The queue, scheduler, API, database and
front end are driven by the tool's descriptor and need no change: the Tools page, per-project
checkboxes, health, versions and statistics appear automatically.

A tool does not have to be an external program: `crtsh.go` queries a web service from the worker
itself. Such a tool sets `Builtin: true` in its descriptor (no binary is looked for), and its `run…`
method records the execution itself with `StartToolExecution` and `x.finish` instead of `x.runTool`.

## 1. Probe the real binary first

Build the pinned version and look at what it actually does — flags, output format, exit codes, what it
prints when a query fails. Record what you observed in a comment at the top of the adapter (see
`subfinder.go` and `dnsx.go`). Do not write an adapter from memory or documentation alone.

## 2. Descriptor

```go
var myToolDescriptor = Descriptor{
    ID: "mytool", Name: "MyTool", Module: ModuleSubdomainEnum,
    Description: "…what it does and what it sends to whom…",
    Binary: "mytool", Intrusiveness: Passive, // or DNS; higher levels need a new constant and scope checks
    OutputFormat: "JSON Lines", PinnedVersion: "1.2.3", License: "MIT", Homepage: "https://…",
    DefaultEnabled: true,
    DisableEffect: "…what the user loses when it is switched off…",
    Options: []Option{
        {Key: "threads", Label: "Concurrency", Help: "…", Type: "int", Min: 1, Max: 50, Default: 10},
    },
}
```

Add it to `Registry()`. Rules for `Options`:

- Only `int`, `bool` and `list` (with an item validator). Every value is checked by `Validate`.
- **Never** add a free-text "extra arguments" option. If a flag is worth exposing, give it its own option.

## 3. Invocation builder

Return an `Invocation{Path, Args, Dir, Stdin}`.

- Arguments are an array; there is no shell. Check every externally derived value (`isSafeHost`) and
  refuse to build if it is not canonical.
- Pass target lists on stdin or in a file inside `Dir`, not as arguments.
- Secrets go into a file inside `Dir` with mode 0600 (or stdin). Never into `Args`. The directory is
  private to the run and deleted afterwards; the environment is not inherited.

## 4. Line parser

`func ParseMyToolLine(line []byte) (Finding, bool)` — return `false` for anything that is not a
well-formed result. The pipeline counts those as *rejected* and shows the count; nothing is dropped
silently. Treat every field as hostile: the pipeline canonicalises hostnames and addresses again before
storing them.

## 5. Pipeline step

In `runner.go`: add a `plan` in `prepare` (`add("kind", descriptor, input)`), and a `run…` method that
calls `x.runTool(ctx, p, build, onLine)`. In `onLine`, hand hostnames to `x.ingestHost` (which applies
scope, de-duplication, sources, observations and events). `runTool` records state, version, duration,
counts, exit code and a redacted stderr tail.

If the tool produces a new kind of asset, add the type to the `assets.type` check constraint in a new
migration and decide which relationships it creates.

## 6. Image

Add a pinned build step to `deploy/docker/Dockerfile.worker`. Go tools: `go install module@version`
(verified against the Go checksum database). Other tools: download a release, verify its published
checksum in the Dockerfile, and document the licence in `THIRD_PARTY_LICENSES.md` (`scripts/licenses.sh`
covers Go and npm dependencies of Watchtower itself, not bundled tools).

## 7. Tests

- Table tests for `Validate` including injection attempts, and for the argument vector (secrets absent).
- Parser tests on lines captured from the real binary, plus junk.
- Add replay output to `internal/testdb/faketools.go` if the pipeline test should cover the new step.
- Extend `deploy/lab` and `web/e2e` so the real binary runs in the closed lab.
