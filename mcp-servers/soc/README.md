# SOC profiles for MCP Security Platform

One backend per source. The platform injects a service bearer and caller identity.
The SOC profile has no other MCP tools, no model calls and no write operations.
Requests use the existing per-source relay and TLS front. Raw messages, agent names,
tags and addresses are excluded from the source queries.

| Tool | Scope |
|---|---|
| soc_wazuh_alerts | Last 15 minutes, rule level 7 and up, newest first. The reference hashes index and document ID. |
| soc_zabbix_problems | Problems started in the last 24 hours at severity 2 and up, including recent recoveries. A recovery requires consistent r_eventid and r_clock. |

Both accept an empty object. Wazuh reads up to 257 hits and returns at most
256. Zabbix retains the previous 51-hit request and 50-row cap. See
[Wazuh snapshot limits](WAZUH-BURST.md).
A partial page is a snapshot. There is no cursor or guarantee of complete coverage.
Older open problems and recoveries outside the Zabbix recent window can be missed.

## Verification and packaging

Use the platform SDK from this checkout and its dependencies. Supply the
trusted local adapter directory in SOC_ADAPTER_DIR. This external dependency
must contain common/gateway_auth.py (the GatewayAuth middleware), plus
wazuh/alerts-front.py and zabbix/front.py for the fixed source relays.
Only package reviewed adapters that enforce service identity and the
SOC_ONLY routes. The client and interval tests can run without adapters. Transport tests use the SDK and Starlette TestClient in
process with synthetic secrets and data. No production connection is needed.

    export PYTHONPATH="$PWD/../../sdk/mcphub-sdk:$SOC_ADAPTER_DIR/common"
    python3 -m unittest discover
    ./package.sh /absolute/path/to/a/new/directory

Check SHA256SUMS in the output. Each backend uses the matching SDK base and
GatewayAuth. FastMCP argument validation uses the 1.x tool manager and was
tested on 1.30.0. Verify discovery again on the actual image. Deploy only the
matching packaged front with its soc_feed.py. The packaged front selects the
fixed SOC operation for the corresponding service identity. Keep the existing
Squid identity separate. Check for existing consumers before changing any
profile. The old apply scripts build different servers and change credentials.

## Onboarding

The checked-in registry.json uses non-routable examples. Keep the private
inventory outside Git. Set SOC_FRONT_IP for each backend to the pinned IPv4
address for its source. The operator client reads the approved gateway IPv4
address from ~/.config/soc-mcp/mcp-gateway. Maintain this file with
the same access controls as the platform CA.

Compare the private registry against the authenticated platform inventory. Match both
name and URL. Reuse an existing matching entry. Never submit a duplicate. Wait
for a verified read-only source identity, an approved network route, matching
certificate and tested HTTPS backend before submitting a missing entry.
Follow the platform procedure for owner consent, independent approval,
discovery, service credentials, scan, release and client access. Only the named
tool belongs in each profile. Stop on additional tools. Test an authenticated
call through the platform before declaring the feed operational.

## Local review

Run triage.py with the Pi client environment loaded from the existing private
Pi configuration. It uses the platform CA and gateway only. Omit flags to
read local state. Use `--poll --source wazuh` for a Wazuh-only snapshot or
`--source wazuh` for its local queue. The filter applies before counting and paging.
--poll takes one snapshot and exits 2 if a source is blocked,
failed or partial. --mark SOURCE ID reviewed records a local review. Using
defer keeps the item in the queue. Neither operation acknowledges a problem,
closes an alert or sends a message. A missing row never resolves a case.
Local priority review starts at Wazuh level 12 or Zabbix severity 4.

### Wazuh shift report

Run `python3 wazuh_watch.py` on the operator host for a local 24-hour JSON
summary. This reads the same review queue and initializes any missing tables.
It makes no network calls. Use the restricted Pi environment described above
and `python3 wazuh_watch.py --run 60` to request 60 snapshots in the foreground.
The count is bounded to 1–1440. Allow at least a minute between completed checks
plus request time. Only one watch can run against the local directory. The foreground command never installs a timer, sends messages or changes incidents.

Load the trusted Pi shell profile in a private shell with tracing disabled.
Its `MCP_PLATFORM_TOKEN` export may use command substitution. Plain dotenv
parsers and systemd EnvironmentFile do not execute that substitution. The
client rejects unresolved shell expressions before making an HTTP request.
Never evaluate arbitrary profile text or print the resulting environment.

For each attempt the client checks the gateway catalog and requests only
`soc_wazuh_alerts` with empty arguments when available. It prints one summary per
attempt. Exit 2 indicates at least one blocked, failed, partial or stale poll.
Local-only mode exits 0 on a successful read. Check the summary separately for
earlier gaps. Ctrl-C stops the watch. A new run resumes the existing queue and
starts a new attempt count. Keep the SQLite database in its private state directory.
It contains projected review records and check history. It grows with use.

- `last_check` describes the latest attempt. `checks` counts the last day's
  attempts by result. `stale` flags an absent snapshot, clock skew into the future
  or a snapshot older than two minutes. A fresh partial page still has limited coverage.
- A validated sample's source timestamp and partial flag commit atomically with
  its cards. Duplicate IDs across samples preserve previous review decisions.
  Conflicting IDs or a regressing source timestamp reject the whole sample.
  Old checks predating this client cannot supply source timestamps.
- `coverage` reports epoch seconds for the latest valid and complete snapshots.
  The last day is measured using the union of complete 15-minute query windows.
  `before_tracking_seconds` predates the first recorded window. `expired_seconds`
  and `expired_gaps` measure intervals outside complete windows that a new poll
  can no longer cover. `awaiting_seconds` might still be covered by the next poll.
  Partial pages never advance complete coverage. There is no historical cursor.
  These measurements describe query windows only. They cannot detect events
  arriving late into the index or establish that all relevant alerts were observed.
- `incidents` groups pending Wazuh alerts by rule and fixed UTC quarter-hour,
  using the highest level for review priority. Counts are provisional because
  the feed omits hosts. They can group distinct incidents or split a single one.
  `older_pending_alerts` retains visibility of the backlog. Investigate through
  the local Wazuh queue. Never infer resolution from absence in a later snapshot.

Run the synthetic client tests offline with
`python3 -m unittest test_triage test_wazuh_watch`.


### Optional scheduled Wazuh report on the designated host

The user timer runs one read per activation, one minute after the previous
execution finishes. There is no catch-up burst. The service has 50 seconds,
128 MiB of RAM and a 50% CPU quota. Each poll requests the existing Pi MCP
catalog and can invoke only `soc_wazuh_alerts` with empty arguments. The
gateway client uses its configured CA, verifies HTTPS and refuses redirects.
There is no call to a model, notification service or incident action.

The isolated Python process starts with HOME only. It checks the private Pi
profile, gateway and expected key reference before reading the existing Pi
credential directly. It never evaluates shell code, copies key material to
a unit or places a key on a command line. A changed profile blocks polling
until reviewed. The service discards stdout and stderr.

The only report is `~/.local/state/soc-mcp/watch/latest.json`. The
private `watch/reviews.sqlite` cache holds validated projections for up to
25 hours of active polling (96 MiB database cap). Expired rows are removed
on the next activation, pages are reused. No raw events are written. The
manual database and its review decisions stay separate. The scheduled counts
cover this monitor's observations only. Compare `period_end` with the
current time before relying on the report. A stopped service leaves its
last file unchanged. Check `coverage` and `last_check` even if systemd
reports success. An exit code of 2 indicates partial or stale coverage and
is accepted by systemd. Code 1 indicates a failed or blocked run.

Set ConditionHost in both example units to the designated host before use.
On that host, install an inspected revision from this directory. First verify
that the destination names are unused, or stop the existing timer and
service and keep a copy of the previous installation.

```sh
install -d -m 0700 "$HOME/.local/share/df-wazuh-watch"
install -m 0600 soc_feed.py triage.py wazuh_watch.py wazuh_timer.py "$HOME/.local/share/df-wazuh-watch/"
install -m 0600 df-wazuh-watch.service df-wazuh-watch.timer "$HOME/.config/systemd/user/"
systemd-analyze --user verify df-wazuh-watch.service df-wazuh-watch.timer
systemctl --user daemon-reload
systemctl --user enable --now df-wazuh-watch.timer
systemctl --user list-timers df-wazuh-watch.timer
systemctl --user show df-wazuh-watch.service -p Result -p ExecMainStatus
```

To roll back, run `systemctl --user disable --now df-wazuh-watch.timer`
then `systemctl --user stop df-wazuh-watch.service`. Restore the previous
files if replacing an existing installation, then run
`systemctl --user daemon-reload`. Retain the private cache for review.

### Partial pages and local response

The timer keeps the original full-window metrics. Separately,
`coverage.indexed_seconds` takes the union of complete windows and ordered
partial suffixes in the last day. For a partial page only whole seconds
strictly after its oldest timestamp and before its sample time count.
Unsorted, future, tied-at-sample and legacy partial pages get no credit.
This assumes the fixed newest-first query and measures only what was indexed
at query time. Late arrivals remain possible. Never add the two coverage
metrics together. `unverified_tracked_seconds` excludes pre-tracking time.

`volume` counts newly stored alerts and repeats over the last day.
`partial_without_overlap` counts truncated pages with no previously known
IDs, including first reads. It cannot count lost events. An overlapping
page can still miss late-indexed events.

For local review on the designated host use the installed script in a private terminal.
The queue contains projected identifiers and must stay out of logs and chat.

    watch_script="$HOME/.local/share/df-wazuh-watch/wazuh_timer.py"
    python3 -E -B -S "$watch_script" --queue
    python3 -E -B -S "$watch_script" --defer "$ID"
    python3 -E -B -S "$watch_script" --reviewed "$ID"

These options only access the existing scheduled cache. They do not poll,
notify, alter source alerts, or change the separate manual queue. Inspect
high-priority cases first and verify them in the authorized console. Defer
uncertain cases. Mark a reviewed ID only after human review. The next
scheduled report reflects the decision. Decisions expire with this cache.
Without options the script performs its normal scheduled check.
