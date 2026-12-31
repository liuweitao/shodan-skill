# Search, hosts, and saved queries

Use these read-only commands with an authenticated Shodan account:

```text
shodan-skill host info <IP> [--history] [--minify]
shodan-skill search hosts <QUERY> [--page N] [--facets LIST] [--facet-catalog FILE] [--[no-]minify] [--fields LIST] [--limit N]
shodan-skill search count <QUERY> [--facets LIST] [--facet-catalog FILE]
shodan-skill search facets
shodan-skill search filters
shodan-skill search tokens <QUERY>
shodan-skill query list [--page N] [--sort votes|timestamp] [--order asc|desc]
shodan-skill query search <TERM> [--page N]
shodan-skill query tags [--limit N]
shodan-skill scan ports
shodan-skill scan protocols
```

`search hosts` can consume one query credit when the query contains a filter and additional credits for pages after the first. It displays a credit preview and executes directly by default; use `--dry-run` to preview without sending. The credit-consuming request is not automatically retried. The [REST specification](https://developer.shodan.io/api) lists `search count` as free of query charges, including facet information. An education account reported a one-credit balance drop with facets. Reconcile actual balances before relying on that estimate. `--limit` truncates the returned `matches` locally and does not change the documented API request. Host information, search metadata, saved-query directory methods, ports, and protocols are read-only.

Validate IPs locally, including IPv6. Require page and limit values of at least 1. Send `fields`, `facets`, `minify`, and history parameters without silently changing their API meaning. Consult the current dynamic filters and facets endpoints rather than a hand-maintained list.

## Search records and host history

Each `search hosts` match describes one service observation. Several matches can share an IP. Check the [banner field paths](data-schemas.md) before concluding that details are missing. Search defaults to `--minify`, which can truncate large fields. Check `metadata.truncated` when available. `--no-minify` disables that option. `--fields` independently restricts which fields are returned.

`host info` groups observations by IP. Use `--history` to request historical banners in `data.data[]`. Do not expect a separate `history` key. Host `--minify` omits banners. Leave it off when reviewing history. Missing fields alone do not justify bypassing the CLI or repeating a request.

When the requested scope includes host details, reuse existing records and estimate additional requests and time by distinct IP before any follow-up. See [batch review](bulk-harvest.md) for page budgets and coverage.

## Interpreting results

- `query list` returns the current page under `data.matches` and the directory size under `data.total`. A missing `matches` field is a schema error. An empty list is a valid page.
- A reported education-plan search stopped near 1,000 records. Treat any incomplete page set as partial coverage and report the difference from `data.total`. Avoid assuming a universal cap.
- For REST search, use the short facet `country`, optionally `country:5`. Both `country_name` and `country.name` have returned null. A null or absent facet is inconclusive even if the request succeeded.

## Local facet diagnostics

`search hosts` and `search count` warn on those common mistakes by default. For other names, save the JSON stdout of `shodan-skill search facets` and supply it with `--facet-catalog FILE` alongside `--facets`. Check command help for this option on older installations. The file may contain the success envelope or its nonempty list of names (UTF-8, at most 1 MiB). Refresh stale catalogs explicitly.

The CLI checks each comma-separated name independently of its count suffix, warns on stderr and suggests close matches. It preserves the request and result, and makes no additional HTTP request. A bad catalog is a usage error before transport. Trends and Exploits have separate vocabularies.

Official source: <https://developer.shodan.io/api>
