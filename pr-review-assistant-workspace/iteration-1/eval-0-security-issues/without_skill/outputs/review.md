# PR Review

**Verdict: Request changes (do not merge).** This PR has several critical security vulnerabilities, including remote code execution and SQL injection, plus committed production secrets.

## Critical

### 1. Remote code execution via `eval` (`app/routes/reports.py`, `compute_metric`)
```python
formula = request.json.get("formula", "0")
value = eval(formula, {}, totals)
```
`eval` on user input lets any caller run arbitrary Python. Passing `{}` as globals does not sandbox it, because `__builtins__` is still injected. For example, `__import__('os').popen('...').read()` works. Any client that can reach this endpoint can take over the server.

**Fix:** Do not use `eval`. Parse the formula with `ast.parse(formula, mode="eval")` and walk the tree, allowing only a whitelist of nodes (`BinOp`, `UnaryOp`, `Constant` numbers, `Name` limited to `revenue`, `cost` and `units`, and the operators `+ - * /`). Alternatively use a purpose-built safe evaluator such as `simpleeval`. Also validate that `formula` is a string with a length limit. Catch evaluation errors and return a 400, and handle `ZeroDivisionError`.

### 2. SQL injection (`app/routes/reports.py`, `search_reports`)
```python
query = f"SELECT ... WHERE owner = '{owner}' AND status = '{status}'"
cursor.execute(query)
```
`owner` and `status` come straight from the query string and are interpolated into the SQL. A request like `?owner=' OR '1'='1` returns every row, and UNION or stacked queries can expose or modify other data. The DB credentials in this PR are also an admin account, so the impact is larger.

**Fix:** Use parameterized queries, as `get_report` and `compute_metric` already do:
```python
cursor.execute(
    "SELECT id, title, owner, status FROM reports WHERE owner = %s AND status = %s",
    (owner, status),
)
```

### 3. Hardcoded production secrets (`app/config.py`)
```python
DB_USER = "reports_admin"
DB_PASSWORD = "Rep0rts!Prod2024"
REPORTS_EXPORT_TOKEN = "rpt_live_7f3a9c2e8b1d4f60"
```
A production DB admin password and a live export token are committed to source control. They stay in git history even if removed later, and they are visible to everyone with repo access, CI logs and forks.

**Fix:**
- **Rotate both credentials now.** Treat them as compromised as soon as this branch was pushed. Removing them from the diff is not enough.
- Load them from the environment or a secrets manager, consistent with the existing `DB_HOST` and `DB_NAME` lines: `os.environ["DB_PASSWORD"]`.
- Use a least-privilege DB role for the app, not `reports_admin`.
- If this has been pushed, consider rewriting history or at least scanning for other exposure. Add secret scanning (for example gitleaks or GitHub push protection) to CI.

## Medium

### 4. `ast.literal_eval` on request data (`save_filters`)
`literal_eval` is much safer than `eval` and does not execute code, so this is not RCE. Still:
- It can be forced to consume lots of CPU or memory, and deeply nested input can crash the interpreter with `RecursionError` or `MemoryError`. The Python docs warn about this. These exceptions are uncaught, so the result is a 500, or a DoS if the input is large.
- A malformed string raises `ValueError` or `SyntaxError`, which is not handled and returns a 500 instead of a 400.
- `request.json.get(...)` fails if the body is not JSON or not an object, or if `filters` is not a string.
- The filters are stored as `str(filters)`, so the Python-literal format is kept in the database and has to be parsed again on read.

**Fix:** Prefer JSON (`json.loads`, or accept `filters` directly as a JSON object) and use a `JSONB` column. If the legacy dashboard must be supported, convert it at the edge. Either way, enforce a request size limit, validate the keys and values against a schema, and catch `(ValueError, SyntaxError, MemoryError, RecursionError)` to return a 400.

### 5. No authentication or authorization visible on the new endpoints
`/search`, `/<id>/metric` and `/<id>/filters` (a write) take a `report_id` or `owner` from the client. The diff shows no auth decorator and no check that the caller owns the report. This allows IDOR (reading or modifying other users' reports) and owner enumeration through `/search`. Confirm that the blueprint has auth applied globally. If it does not, add it and check ownership.

## Low / nits

- **`SMTP_PASSWORD = os.environ["SMTP_PASSWORD"]`** raises `KeyError` at import time if the variable is unset. That breaks local development and tests, and it breaks any deployment that does not send email. It is also inconsistent with the hardcoded values next to it. Failing fast is reasonable for required secrets. If so, do it deliberately and document it, or use `.get()` with validation where SMTP is actually used. Nothing in this diff uses `SMTP_PASSWORD`, so check that it is needed.
- **Unused config:** `REPORTS_EXPORT_TOKEN` is not referenced in this diff. If it is needed, load it from the environment.
- **`compute_metric`:** `cursor.fetchone()` can return `None` for an unknown `report_id`, so `dict(None)` raises a 500. Return 404 like `get_report` does. `request.json` can also be `None` or non-dict.
- **`search_reports`:** There is no pagination or `LIMIT`, so it can return an unbounded result set. Add a limit and an index on `(owner, status)` if the table is large.
- **Tests:** No tests are included. Add tests for the injection and `eval` abuse cases (they should be rejected), invalid filters, a missing report and an unauthorized caller.
- **Scope:** Consider splitting the config and secrets change from the route changes so the secret rotation can be handled separately.

## Summary of required actions before merge
1. Remove `eval`. Replace it with a whitelisted AST evaluator.
2. Parameterize the `/search` SQL.
3. Remove the hardcoded secrets, rotate the DB password and export token, and move them to the environment or a secrets manager.
4. Harden `save_filters` (JSON, error handling, size limits).
5. Confirm authentication and authorization on the new routes.
