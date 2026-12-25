# comma-archive-python

Reads and checks a [Comma Compliance](https://docs.commacompliance.com/api/) archive from Python. This is an unofficial sample, not made or approved by Comma. Python 3.9 or newer, standard library only. It only reads: there is no method that changes anything.

It has not been run with a real token yet. See [What was checked](#what-was-checked).

```python
import os
from comma_archive import Comma

comma = Comma(os.environ["COMMA_TOKEN"])

for team in comma.all("/teams"):
    print(team["id"], team["name"])

# Every page, by cursor
for record in comma.records(42, record_type="inbound_email", archived_from="2026-01-01T00:00:00Z"):
    print(record["id"], *comma.verify(record["id"]))
```

`get(path)` reads one answer and `all(path)` every item of a list, for any `GET` path in Comma's [API file](https://app.commacompliance.com/api/v1/openapi.yaml).

## Checking a sealed record

What `content_hash` covers depends on the record type, and the API file warns that the wrong rule gives a mismatch that is not tampering. `verify` follows those rules and answers `match`, `mismatch` or `cannot check`, with a reason:

| Record type | What `verify(id)` does |
| --- | --- |
| `inbound_email` | Downloads the original and compares it. `cannot check` if only its metadata is left, or if the original is gone |
| `artifact_version` | Compares the file that you pass: `verify(id, file="report.pdf")` |
| `attachment` | The same, but a file that differs is `cannot check`, because some attachments are sealed with another hash |
| `message`, `call` and all others | `cannot check`. The API gives no way to do it, so ask Comma for a fixity attestation |

Checking an `inbound_email` needs the `worm_extract` scope and writes a line in Comma's audit log.

## Search

```python
import os
from comma_archive import Comma, CommaError

comma = Comma(os.environ["COMMA_TOKEN"])
try:
    for hit in comma.search(42, "guaranteed return", archived_from="2026-01-01"):
        print(hit["search_context"].get("sender"), hit["search_context"].get("body"))
except CommaError as error:
    print("No result:", error)
```

When search is switched off or broken, Comma answers 200 with an empty list. In a compliance review that must not look like "nothing found", so `search` raises instead.

## Errors and limits

- A failed call raises `CommaError` with `status`, `code` and `body`.
- A lost answer, a 5xx and a 429 are tried again, three times at most. A download is only repeated after a 429, because each one is audit-logged.
- The token is not sent to another address if Comma redirects.

## What was checked

- Tests against a local stand-in server, on Python 3.12. The GitHub workflow adds 3.9 and 3.14.
- Lists, search, single records and `verify` against a mock server (Prism) made from Comma's API file. It repeats one page for ever and its search always says "degraded", so reading to the end is only covered by the tests.
- Not checked: any call with a real token, or a real sealed record.

MIT licence.
