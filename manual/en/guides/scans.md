# Scans

Only scan targets you are authorized to assess. Validate the exact target list before execution and do not broaden a requested CIDR or address set.

## Reference and status commands

```bash
shodan-skill scan ports
shodan-skill scan protocols
shodan-skill scan list --page 1
shodan-skill scan status SCAN_ID
```

Ports and protocols return Shodan reference data. List and status read existing scan metadata.

`scan status` may return only `count`, `created`, `id` and `status` under `data`, even at `DONE`. There is no `scan results` command.

On one education account, all five batches covering 2,020 targets were still in `QUEUE` after 13 h 39 min to 14 h 33 min at the last check. The 20-target pilot had already used 20 credits at submission. The final wait is unknown. Allow for an overnight delay, save the ID and return without blocking. Set a deadline for asynchronous status checks and avoid duplicate submissions.

## Submit an on-demand scan

Preview without a request:

```bash
shodan-skill --dry-run scan submit 192.0.2.10 --service 443:https
```

Execute the explicitly requested scan:

```bash
shodan-skill scan submit 192.0.2.10 --service 443:https
```

Targets accept validated IP addresses and CIDRs. Repeat `--service PORT:PROTOCOL` for custom services. `--force` requests the official SDK-compatible Enterprise re-scan behavior and is identified in the preview. On-demand scans can consume scan credits.

## Internet-wide scan

```bash
shodan-skill --dry-run scan internet 443 https
shodan-skill scan internet 443 https
```

Internet-wide scans require Enterprise access and have broad external impact. The deterministic preview identifies the operation, target scope, credit category, and reversibility before direct-mode execution.

In strict mode, append `--confirm --acknowledge-authorization` to the leaf command. In direct mode those compatibility options are not required.

Dynamic identifiers and path fragments are checked locally to prevent separators or traversal segments from altering the intended endpoint.

Official REST reference: <https://developer.shodan.io/api>
