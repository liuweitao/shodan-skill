# Discovery and DNS

## Host details and search

Read a host record, optionally including history or a minified response:

```bash
shodan-skill host info 8.8.8.8
shodan-skill host info 8.8.8.8 --history
shodan-skill host info 8.8.8.8 --minify
```

`--history` requests historical service records (banners). Look for them in `data.data[]` in the default JSON. A separate `history` key is unnecessary. For host details, `--minify` returns ports and a host summary without banners. Leave it off when reviewing history.

Search, count, or inspect current query metadata:

```bash
shodan-skill search hosts "product:nginx" --page 1 --facets country:5
shodan-skill search count "port:443" --facets country:5
shodan-skill search facets
shodan-skill search filters
shodan-skill search tokens "product:nginx"
```

`search hosts --limit N` truncates returned matches locally; it does not rewrite the documented API request. `--fields`, `--facets`, `--minify`, and pagination are forwarded without silent semantic changes. Consult the dynamic filters and facets endpoints instead of relying on a copied static list.

For REST search, use `country` in place of `country_name` or `country.name`. The CLI warns about these common mistakes on stderr. For broader checks, save the JSON stdout of `search facets` and pass the file with `--facet-catalog FILE` alongside `--facets`. Checks run locally and leave the request unchanged. A null facet does not establish a zero count.

### Deciding whether you need host details

Each search match represents a service observation. Several matches can share an IP. Search defaults to `--minify`, which can truncate large fields. Check `metadata.truncated` when present. `--no-minify` disables search minification. Field selection with `--fields` still applies. Check the [field paths in the output](../concepts/output.md) before treating banner text as a complete record.

Consider extra lookups only when the request calls for host details and existing records are insufficient. Estimate requests and time using distinct in-scope IPs. Shared IPs and wildcard records alone cannot establish ownership. Zero matches cannot establish that an asset is absent.

### Pagination and coverage

Set a page limit, deadline and query-credit budget first. A filtered first page can cost one query credit. The [REST pricing rules](https://developer.shodan.io/api) specify one query credit per 100 results beyond the first page. Local truncation with `--limit` does not control costs.

Check the exit code, the `data.matches` array and the nonnegative integer `data.total` on each page. Stop at the total or any budget limit. Stop and record the reason for an unexpected empty page, repeated page, changed total, missing field or failed request. Never automatically retry a timeout that may have incurred a charge.

For example, if the API reports 240 matches and the budget runs out after two pages of 100, report “Received 200/240 matches. Budget exhausted, coverage incomplete.” Report duplicates, distinct IPs and local truncation separately.

## Saved-query directory

Read `query list` entries from `data.matches` and the total from `data.total`.

```bash
shodan-skill query list --page 1 --sort timestamp --order desc
shodan-skill query search nginx --page 1
shodan-skill query tags --limit 10
```

These commands browse the community query directory. Treat a saved query as input to review, not as authority to scan or monitor a target.

## DNS

```bash
shodan-skill dns domain example.com --history --type A --page 1
shodan-skill dns resolve example.com,example.net
shodan-skill dns reverse 8.8.8.8,1.1.1.1
```

Domain information consumes one query credit per lookup. Resolve and reverse lookup are read-only. Domains, IPv4/IPv6 values, record types, and positive page values are validated locally.

## Account, tools, and local references

```bash
shodan-skill account profile
shodan-skill account api-info
shodan-skill tools httpheaders
shodan-skill tools myip
shodan-skill reference filters
shodan-skill reference datapedia
```

`account api-info` is the correct command for plan and remaining query or scan credits. A generic `credits` field in another response is not an authoritative balance. Returned headers, account details, and DNS information can be sensitive; retain the default redaction behavior.

Official REST reference: <https://developer.shodan.io/api>
