# Wazuh snapshot limits

## Contract

The same read-only tool accepts an empty object and keeps its existing output
fields. The front requests 257 indexed alerts, newest first, at rule level 7 or
above in the previous 900 seconds. A valid 257th hit sets `partial=true`. The
client receives at most 256 events. Exactly 256 hits can be a complete response.
A partial response still represents an incomplete window. Polling faster cannot
recover events already pushed out of a snapshot. Ties and late indexing prevent
a claim of complete alert coverage.

The new validator accepts partial Wazuh responses with exactly 50 or 256 events.
The earlier validator rejects pages above 50. Zabbix retains its previous 51-hit
request, 50-event cap, field checks and recovery rules. Packaging produces both
profiles because they share source. Do not roll out Zabbix with this candidate.

The Wazuh projection rejects a timeout, early termination, failed shards, more
than 257 returned hits and contradictory hit totals when supplied. It checks the
lookahead event too. Each timestamp must include a timezone and be inside the
closed interval from `as_of - 900` through `as_of` before conversion to integer
seconds. Equal timestamps are allowed. A later hit may never have a newer time.
Fractions with more than six digits are rejected. If a sort key is present,
expect one integer matching the source time in epoch milliseconds.

Verify these indexer assumptions before promotion. For example, a fractional
timestamp after the upper bound in the same second will cause the front to fail
the entire page. Unexpected date mappings or sort formats also require review.

## Offline measurements

The synthetic `test_soc.burst` fixture used a ten-digit epoch, level 16 and
eight-digit rule ID. Sizes are bytes. The first two payloads use Python's default
JSON encoding. The third is the body from the in-process FastMCP transport with
request ID 1, including structured output and its text representation.

| Hits returned | Index response | Projected page | MCP response | Partial |
| ---: | ---: | ---: | ---: | --- |
| 0 | 109 | 72 | 272 | no |
| 1 | 300 | 195 | 566 | no |
| 50 | 9,758 | 6,320 | 14,874 | no |
| 51 | 9,951 | 6,445 | 15,166 | no |
| 128 | 24,813 | 16,070 | 37,650 | no |
| 255 | 49,324 | 31,945 | 74,734 | no |
| 256 | 49,517 | 32,070 | 75,026 | no |
| 257 | 49,710 | 32,069 | 75,024 | yes |

The existing 131,072-byte limit applies independently at the index response,
front response and queue client. The full MCP body exceeds 64 KiB. Test the
actual gateway, relay, response policies and proxy framing before release.
With 257 synthetic 512-character document IDs the index payload alone reached
174,098 bytes. The front rejects oversized responses with HTTP 502. The
four-second search timeout remains unchanged.
