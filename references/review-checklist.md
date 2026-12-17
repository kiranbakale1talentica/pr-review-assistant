# PR Review Checklist

Shared review standards for the pr-review-assistant skill. Work through each section against the **changed code only**. Every item says what to look for and why it matters, so the reason can go straight into a finding.

Default severity is shown in brackets. Raise or lower it based on where the code runs (request path vs. one-off script, production vs. test) and what data it touches.

## Contents
- Security
- Performance
- Maintainability and correctness

---

## Security

- [ ] **Secrets in code** [Critical]: passwords, tokens, API keys, private keys or connection strings with credentials in source, config or frontend code. *Why:* anything committed stays in git history even after deletion, and frontend code ships to every browser. The fix is to rotate the secret, not just delete the line.
- [ ] **Injection** [Critical]: SQL, shell, LDAP or template strings built by concatenating or interpolating input. *Why:* attacker-controlled input changes the command itself. Fix with parameterized queries or argument lists.
- [ ] **Dynamic code execution** [Critical]: `eval`, `exec`, `new Function`, string-based `setTimeout`, unsafe deserialization (`pickle`, `yaml.load`, Java `ObjectInputStream`). *Why:* lets input run arbitrary code on the server or in the browser.
- [ ] **Missing authorization** [Critical]: new endpoints, admin actions or bulk operations (delete-all, export) without an auth or ownership check. *Why:* any caller can perform the action or read other users' data.
- [ ] **Input validation at trust boundaries** [Warning]: request bodies, query params and file uploads accepted without type, length or range checks. *Why:* bad input causes crashes, data corruption or abuse.
- [ ] **XSS** [Warning]: `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `document.write` with data that could come from users. *Why:* script injection into other users' sessions.
- [ ] **Sensitive data exposure** [Warning]: stack traces, internal IDs, tokens or PII in API responses, error messages or logs. *Why:* helps attackers and can breach privacy rules.
- [ ] **Transport and crypto** [Warning]: TLS verification disabled, weak hashes (MD5/SHA1) for passwords, `Math.random`/`random` for tokens. *Why:* breaks confidentiality guarantees.
- [ ] **Permission and config files** [Warning]: CI workflows, IaC, Docker files, agent config (e.g. `.claude/settings.json`) that widen permissions or disable checks. *Why:* config changes alter what code or agents are allowed to do, with no code review signal.

## Performance

- [ ] **Blocking calls on request paths** [Warning]: `Thread.sleep`, `time.sleep`, synchronous I/O or `.Wait()` inside handlers, services or event loops. *Why:* each blocked thread adds latency to every request and reduces how many requests the server can handle.
- [ ] **N+1 queries** [Warning]: a query or HTTP call inside a loop over results. *Why:* one page load turns into hundreds of round trips as data grows.
- [ ] **Unbounded work** [Warning]: `findAll()`/`SELECT *` without pagination or limits on user-facing endpoints, loading whole files into memory. *Why:* fine in dev, times out or runs out of memory in production.
- [ ] **Missing indexes for new query patterns** [Suggestion]: new filters or sorts on columns that are probably not indexed. *Why:* full table scans as data grows. Only raise when the query is in the diff.
- [ ] **Expensive work repeated** [Suggestion]: the same computation, regex compilation or remote call repeated in a hot path where caching is safe.
- [ ] **Frontend re-renders and bundle size** [Suggestion]: large new dependencies, or functions/objects recreated on every render in hot lists.

## Maintainability and correctness

- [ ] **Code that cannot compile or run** [Critical]: calls to functions that do not exist in that language or codebase, wrong types, missing imports. *Why:* the build or the deployed endpoint breaks.
- [ ] **Null and missing-field handling** [Warning]: new fields copied from request objects without null checks, especially into non-null database columns. *Why:* a client that omits the field causes a 500 or overwrites data with null.
- [ ] **Schema changes** [Warning]: new non-null columns without a default or migration for existing rows. *Why:* deployment fails or existing rows become invalid. Check how the schema is managed (migrations vs. ORM auto-update) before reporting.
- [ ] **Dead or misleading code** [Warning]: values computed but never used, methods whose name or comment promises behaviour the body does not do. *Why:* callers rely on behaviour that is not there.
- [ ] **Error handling** [Warning]: swallowed exceptions, generic `RuntimeException` for expected cases (not found → 404), errors that lose the original cause. *Why:* failures become silent or return the wrong status.
- [ ] **FIXME/HACK/TODO markers** [Warning for FIXME/HACK, Suggestion for TODO]: new markers without a linked issue. *Why:* known-broken code ships and is forgotten.
- [ ] **Unrelated changes bundled in** [Suggestion]: config, tooling or docs changes unrelated to the PR's stated purpose. *Why:* harder to review and to revert safely.
- [ ] **Missing tests for new behaviour** [Suggestion]: new logic or bug fixes with no test changes. *Why:* regressions go unnoticed.

## Do not report

- Formatting, whitespace, import order, naming style, or anything a linter/formatter handles.
- Personal preference ("I would have used X") with no production impact.
- Issues in unchanged code, unless the change makes them reachable or worse.
- Anything you cannot point to in the diff or in a file you actually read.
