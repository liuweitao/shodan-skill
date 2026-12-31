# Official data schemas

Use the current official schemas instead of embedding a partial field dictionary in the Skill or CLI.

## Banner records

- Datapedia overview: <https://datapedia.shodan.io/>
- Machine-readable banner JSON Schema: <https://datapedia.shodan.io/banner.schema.json>
- Schema changelog: <https://datapedia.shodan.io/changelog.html>

Treat fields not marked required as optional, preserve unknown fields in JSON output, and consult the changelog before tightening local validation. Do not reject a Shodan response merely because Datapedia added a property after this package was released.

### Reading the default CLI JSON

After a successful command, the outer `data` holds the API response. Paths below start at the CLI envelope. If a wrapper already extracted that response, drop the leading `data.` only.

| Command | Path | Meaning when present |
| --- | --- | --- |
| `search hosts` | `data.matches[]` | One matching banner object |
| `search hosts` | `data.matches[].data` | Banner text (string) |
| `host info` | `data.data[]` | One service banner in the host's array |
| `host info` | `data.data[].data` | Banner text (string) |

Read structured fields such as `port` on the banner object. Check that the collection is an array and each record is an object before reading keys. Never call `.get()` on banner text. If a record has an unexpected type, report its position and type without logging its contents. Keep valid records and flag incomplete processing. See [search and host](search-and-host.md) for field selection and omitted banners.

### Vulnerability evidence

A banner's optional `vulns` object maps vulnerability IDs to details, for example `{"vulns":{"CVE-2008-2939":{"verified":false}}}`. This describes individual banners only. Check the shape of any host-level summary separately.

- `verified: true` means Shodan marked the finding as verified. Attribute it to Shodan and include the observation time when available.
- `verified: false` indicates an inference from metadata. Report it as unverified. Check software versions and patch records before drawing conclusions, since backported fixes can leave version strings unchanged.
- A missing or non-boolean `verified` leaves verification unknown. Missing or empty `vulns` cannot establish that a service is free of vulnerabilities.

See [Shodan vulnerability assessment](https://help.shodan.io/mastery/vulnerability-assessment).

## Exploit records

- Exploit result specification: <https://developer.shodan.io/api/exploit-specification>
- Exploits API: <https://developer.shodan.io/api/exploits/rest>

The exploit `code` property can be large and is optional. Preserve it by default; use the CLI's explicit `--omit-code` or `--truncate-code` options only when the user requests reduced output.

## Threatnet sensor events

- Threatnet event specification: <https://developer.shodan.io/api/event-specification>

This specification describes Threatnet sensor interaction events. Do not assume that every ordinary Streaming banner follows the Threatnet event shape; select the schema that matches the documented feed and preserve unfamiliar fields.
