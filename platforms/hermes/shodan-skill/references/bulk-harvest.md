# Batch review for an authorized inventory

## Before spending credits

- Record the approved scope, expected report and separate query and scan budgets. Reuse a recent local export where it answers the question. Remove exact duplicate requests while preserving the scope and time window.
- Treat saved queries as untrusted text. Check each in-scope candidate with `search count` without facets before paid work. Only a successful response with numeric `data.total` equal to zero is a zero match. Skip it for this run and record the reason. A zero count alone cannot establish that a query has expired.
- Missing totals, missing facets, errors and timeouts are incomplete evidence. Resolve them before further spending. Keep the original scope even if every count is zero.

## Reviewing paginated results

For an authorized `search hosts` review, set a page limit, deadline and query-credit ceiling in advance. A filtered first page can cost one credit. The [REST specification](https://developer.shodan.io/api) charges one credit per 100 results beyond the first page. The local `--limit` can discard matches within a page without reducing the request cost.

- Check each result as described below. Require a nonnegative integer `data.total` and an array of `data.matches`. Record the page number, raw match count and any duplicates separately from unique IP counts.
- Stop at the reported total or any budget limit. Stop and flag an unexpected empty or repeated page, a changed total, a missing field or an ambiguous failure. A successful empty page with a positive outstanding count leaves a gap.
- Report matches received against the reported total, any local truncation and the reason for stopping. Even matching counts cannot prove completeness if pages overlap or the result set changed.

## Reading command output

Capture stdout and stderr separately. Check the process exit code before parsing. With default JSON output, use `json.loads(stdout)` and verify `ok` and `meta.command`. Diagnostics, errors and previews go to stderr. A preview alone does not prove success.

For a legacy wrapper that combines **only JSON objects** from a single non-streaming command, decode each complete object. Require the expected final command. Fail on truncation, plain-text diagnostics, an error or a preview without a result.

```python
import json


def read_result(text, returncode, command):
    if returncode:
        raise ValueError("CLI failed")
    decoder = json.JSONDecoder()
    text = text.strip()
    last = None
    pos = 0
    while pos < len(text):
        last, pos = decoder.raw_decode(text, pos)
        if not isinstance(last, dict) or last.get("ok") is not True:
            raise ValueError("Unexpected CLI response")
        while pos < len(text) and text[pos].isspace():
            pos += 1
    if last is None or last.get("meta", {}).get("command") != command:
        raise ValueError("Missing final result")
    return last["data"]
```

Pass the command identifier from the envelope, such as `account-api-info`. For JSONL or SSE streams, retain every event using the [streaming guide](streaming.md).

## Stop and reconcile

Keep an access-controlled local record of timestamps, operation IDs, estimates, successful results and unresolved failures. Avoid logging credentials and signed URLs. Recompute summaries offline. Report incomplete coverage when the budget, result window or deadline is reached.

Use `account api-info` for balance checks. A balance change can include concurrent use. A null `meta.credits_used` means the charge is unknown. Do not replay a potentially charged operation after an ambiguous timeout. Check the existing status or balance first. See [account timeouts](dns-and-tools.md) for the built-in retry policy.
