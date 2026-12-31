# Output, errors, and redaction

## Stable envelope

Non-streaming stdout defaults to a stable JSON envelope:

```json
{
  "ok": true,
  "data": {},
  "meta": {
    "command": "host-info",
    "credits_used": null,
    "credit_impact": "none",
    "credits_estimated": null
  },
  "error": null
}
```

Use `--output json`, `--output jsonl`, or `--output human` before the command group. Structured success results go to stdout. Diagnostics, mutation previews, reconnect events, and debug events go to stderr.

Streams emit one envelope per JSON Line. With `--stream-format sse`, each envelope is emitted as an SSE `data:` event followed by a blank line.

## Reading search and host results

These paths start at the default JSON envelope. The outer `data` holds the API response. If you have already extracted it, drop the leading `data.` from each path.

| Command | Individual banner object | Raw banner text (string) |
| --- | --- | --- |
| `search hosts` | `data.matches[]` | `data.matches[].data` |
| `host info` | `data.data[]` | `data.data[].data` |

Read structured fields such as `port` on the banner object. Check that the collection is an array and each item is an object before reading keys. Never call `.get()` on raw text. For unexpected types, keep valid results, record the position and type without logging the contents, and mark processing as incomplete.

### Interpreting vulnerability evidence

An individual banner can include a `vulns` object keyed by vulnerability ID, for example `{"vulns":{"CVE-2008-2939":{"verified":false}}}`. Check the structure of host-level summaries separately.

- `verified: true` means Shodan marked the finding as verified. Cite Shodan and the observation time when available.
- `verified: false` indicates an inference from metadata. Label it unverified. Check software versions and patch records, since backported fixes can leave version strings unchanged.
- A missing or non-boolean `verified` leaves verification unknown. Missing or empty `vulns` cannot establish that the service is free of vulnerabilities.

See [Shodan vulnerability assessment](https://help.shodan.io/mastery/vulnerability-assessment).

## Exit codes

| Exit | Meaning |
|---:|---|
| 0 | Success |
| 2 | Usage or strict-mode safety gate |
| 3 | Authentication |
| 4 | Authorization or entitlement |
| 5 | Credits |
| 6 | Network |
| 7 | API, download, or integrity error |
| 8 | Timeout |
| 9 | Interrupted stream or operation |
| 10 | Unexpected internal error |

Scripts should check the exit code before consuming a result. A stream that ends before its requested limit returns a network error rather than presenting partial output as a complete success.

## Recursive redaction

The CLI redacts API keys, credential-like fields, bearer tokens, authorization headers, cookies, notifier parameters, routing keys, webhook URLs, signed download URLs, and proxy credentials from structured output and errors. The Shodan API key is used as query authentication internally but is never displayed in a URL.

Redaction reduces accidental disclosure; it does not make arbitrary output safe to publish. Host data, account details, alerts, headers, and organization membership can still be sensitive even when credentials are removed.
