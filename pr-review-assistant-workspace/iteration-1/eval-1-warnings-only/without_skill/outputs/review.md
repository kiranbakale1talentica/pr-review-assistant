# PR Review: POST /orders/sync and ERP invoice sync

Overall: the structure is reasonable and the SQL is parameterized. However, I would not merge this as is. The endpoint is a long-running, non-idempotent, unauthenticated write path, and failures are silently counted as successes.

## Must fix before merge

1. **Failed ERP calls are reported as synced (`order_sync.py`, `requests.post(...)`).**
   The response is never checked. A 401, 429 or 500 from the ERP still results in `synced.append(order["id"])`. Network errors (`requests.RequestException`, including timeouts) are not caught, so one failure aborts the loop midway and returns a 500 after some invoices were already created. Call `resp.raise_for_status()`, and catch errors per order. Collect `failed` ids separately and return them in the response.

2. **Not idempotent: orders are never marked as synced.**
   `fetch_pending_orders` selects `status = 'pending'`, and nothing updates the status after a successful push. Every call to `/orders/sync` (or a retry after a timeout) re-sends every invoice, creating duplicates in the ERP. Update the order status after a confirmed success, and send an idempotency key (for example, the order id) to the ERP if it supports one.

3. **The endpoint has no authentication or authorization (`orders.py`).**
   Anyone who can reach the service can trigger up to 500 outbound ERP calls with a single POST. Add the same auth decorator or middleware used elsewhere, and consider rate limiting or a lock so that only one sync runs at a time.

4. **The request runs a long synchronous job.**
   500 orders at 0.5s sleep each is at least 250s, and each call can take up to 10s more, so the worst case is much longer. This exceeds typical gunicorn and proxy timeouts, ties up a worker, and makes item 1 worse (the client times out while the work continues). The TODO acknowledges this. At a minimum, enqueue a job and return 202 with a job id. Do not ship the sleep-in-request-handler version.

5. **Credentials handling (`ERP_PASSWORD`).**
   - If the env var is unset, `ERP_PASSWORD` is `None`. `requests` silently drops headers whose value is `None`, so calls go out unauthenticated and you only find out from the ERP's 401 (which is currently ignored, see item 1). Fail fast at startup or at first use if it is missing.
   - It is named "password" but used as an API key. Rename it (`ERP_API_KEY`) so that the name matches its use and secret scanners and reviewers are not confused.
   - `ERP_URL` has a default that points at a real-looking internal host. A missing config in a different environment would send data there. Prefer requiring it explicitly.

## Should fix

6. **`customer` can be `None`.** If the customer row is missing, `customer["currency"]` (and `customer["name"]` in `build_invoice`) raises `TypeError` and aborts the whole batch. Handle it per order (log and skip or mark failed).

7. **Money arithmetic.** Prices from the DB are probably `Decimal`. `Decimal * float` (`... * tax_rate` with `0.18`) raises `TypeError`, and if they are floats you get rounding errors in invoice totals. Use `Decimal` throughout with explicit quantization. Also validate that `discount <= subtotal`, otherwise the tax and total go negative.

8. **`build_invoice` has a 7-positional-argument signature, and the call site passes magic values** (`0.18, 0, True`). This is easy to get wrong silently (the arguments are of mixed types, and positional swaps will not fail). Use keyword arguments or a small dataclass. Move the tax rate to config or to the customer or region data, and note that `notify_email=True` is hard-coded and the customer's `email` is fetched but unused.

9. **N+1 queries and a new cursor per order.** There are 2 queries per order, up to 1000 round trips. Fetch customers and items in bulk (`WHERE id = ANY(%s)` / `order_id = ANY(%s)`) or join in the initial query. This matters because the request is already slow.

10. **The `FIXME` sleep is a rate-limit workaround inside the request path.** Handle 429 responses properly (honour `Retry-After`, back off) in the worker rather than a fixed sleep. Use a `requests.Session` with a retry adapter for connection reuse as well.

## Nits

- No tests are included. At least add tests for the route, for ERP failure handling (item 1), and for `build_invoice` totals.
- `fetch_pending_orders(limit=500)` silently ignores order 501 and beyond. Document it or paginate.
- The docstring says "for every pending order", but it is capped at 500.
- Log failures with order ids (not customer data) so that operators can reconcile.
- The response returns the full list of ids plus a count. That is redundant, and it can be large. The count and the failures are enough.
