# System Guard — SSH Log Analyzer

[Polski](README.md) · **English**

System Guard reads SSH authentication logs locally. It groups events by IP address and explains the score for each address. Select an IP to see which rules fired, how many points each rule added and the accounts involved. The score uses [configurable thresholds](#risk-scoring). See [limitations](#limitations) before drawing conclusions.

## Quick start

| Tool | Required version | Details |
| --- | --- | --- |
| Node.js | 22.13.0 or later | [package.json](package.json) specifies the minimum. [CI](.github/workflows/ci.yml) uses 22.13.0. |
| pnpm | 10.26.0 or later | CI uses 10.28.0. Older versions ignore `allowBuilds` in [pnpm-workspace.yaml](pnpm-workspace.yaml) and may skip install scripts for `esbuild`, `unrs-resolver` and `workerd`. |

The examples run on loopback with [synthetic logs](fixtures/). They need no account, API key, external service or paid runner.

```bash
pnpm install --frozen-lockfile
pnpm test
pnpm dev
```

The tests should finish with `# fail 0` and exit code 0. Open the URL printed by the dev server (usually [localhost:3000](http://localhost:3000)) and import [ssh-auth.log](fixtures/ssh-auth.log). The panel also accepts `auth.log`, `secure` and text files containing sshd records.

For a production build, stop the dev server and run the following commands.

```bash
pnpm build
pnpm start
```

Both servers bind to loopback by default. The production URL is [127.0.0.1:3000](http://127.0.0.1:3000). The panel processes logs in the browser. The separate monitor reads one local file. Keep the default binding for local use.

### Try a quiet log and a missing log

A quiet log and a missing file can both return an empty list. The `error` field tells them apart. In a POSIX shell, run the monitor against a disposable copy of the fixture. Leave the monitor running in this terminal.

```bash
demo_dir=$(mktemp -d)
echo "$demo_dir"
cp fixtures/ssh-auth.log "${demo_dir:?}/guard-auth.log"
pnpm monitor -- --file "${demo_dir:?}/guard-auth.log" --from-start
```

In a second terminal, set `demo_dir` to the directory printed above (for example, `demo_dir=/tmp/tmp.EXAMPLE`, using your own path). Keep the dashboard's live polling off during this example, since each request consumes queued lines.

```bash
curl -s http://127.0.0.1:8789/events
curl -s http://127.0.0.1:8789/events
mv "${demo_dir:?}/guard-auth.log" "${demo_dir:?}/guard-auth.log.old"
curl -s http://127.0.0.1:8789/events
mv "${demo_dir:?}/guard-auth.log.old" "${demo_dir:?}/guard-auth.log"
```

The first request reads six sshd lines. The second returns `"lines":[]` and `"error":null`. After the rename, the monitor reports an error such as `ENOENT`. A poll after restoration should show an active source again. Stop the monitor with `Ctrl+C`.

## Supported log formats

The parser accepts a mixture of traditional syslog and RFC 3339 headers. Compare [the syslog fixture](fixtures/ssh-auth.log) with [its RFC 3339 equivalent](fixtures/ssh-auth-rfc3339.log). Both describe the same events and produce the same counts.

| Header | Displayed time |
| --- | --- |
| `Aug  9 07:05:03 host sshd[123]: …` | `Aug 9 07:05:03` in the server's local time, without a year or zone |
| `2026-08-29T07:05:03.000000+02:00 host sshd[123]: …` | `2026-08-29 07:05:03 +02:00` with the original offset |

For RFC 3339, hover over the time to see the instant in UTC. The main view drops fractional seconds and renders `Z` as `UTC`. The **Aktywność w czasie** chart groups by the recorded hour. Entries from different time zones each keep their own local hour. An RFC 3339 timestamp without a zone, with a space in place of `T`, or with an impossible date or hour goes into the unrecognized category.

Each line represents one record. A truncated line from another service does not affect a valid sshd entry on the next line. The parser only accepts a header at the start of a line, so text inside an account name cannot introduce a second event. The live monitor waits for a newline before processing a partial last line.

### Recognized sshd events

The process name must be `sshd[pid]`, `sshd-session[pid]` (OpenSSH 9.8+) or `sshd-auth[pid]` (OpenSSH 10). Other processes such as `sshd-keygen` are ignored. Each parsed event carries a `rule` identifier for the matching pattern.

| Message pattern | Meaning | Label in the Polish UI |
| --- | --- | --- |
| `Accepted <method> for <user> from <IP> port <n>` | Successful login, including password, public key and keyboard-interactive methods | Zalogowano |
| `Failed <method> for [invalid user] <user> from <IP> port <n>` | Rejected login, including `Failed none` | Odrzucono |
| `Invalid user <user> from <IP> port <n>` | Unknown account | Nieznany użytkownik |
| `Connection closed by`, `Disconnected from`, `Disconnecting … Too many authentication failures`, `Connection reset by` or `Received disconnect from` | Interrupted connection with the account if available | Przerwane połączenie |
| `maximum authentication attempts exceeded for …` | Authentication attempt limit reached | Limit prób (MaxAuthTries) |
| `Did not receive identification string`, `banner exchange: … invalid format`, `Unable to negotiate with …` or `Bad protocol version identification` | Connection without a valid SSH greeting, potentially a probe | Połączenie bez SSH (skan) |
| `message repeated N times: [ <message> ]` | rsyslog repetition, counted N times for N from 1 through 1,000,000 | The inner message's label with ×N and a `Liczba` count in CSV |

**Nierozpoznany wpis** means an unrecognized entry. It contributes to neither the event counters nor the risk score. Examples include unmatched messages such as `Server listening on …`, invalid IP literals, hostnames, missing or out-of-range ports (valid range 0–65535), and unexpected text after the address and port.

The parser reads the source address and port from the end of the record because usernames can contain spaces or address-like text. **Rozpoznane obce konta** counts distinct unknown account names. Two records for `alfa` and one for `beta` give three events but only two distinct accounts.

The [27-line variants fixture](fixtures/ssh-auth-variants.log) produces 4 unknown-user events, 14 rejected logins (including 5 from one repeated message), 5 interrupted connections, 1 attempt-limit event, 2 successful logins, 3 probes and 2 unrecognized entries. See the [format tests](tests/log-formats.test.mjs) and [risk tests](tests/risk.test.mjs).

## Risk scoring

[lib/risk.ts](lib/risk.ts) calculates a separate score for each IP. Under **Polityka**, the default thresholds are `N = 10`, `M = 5` and `R = 3`. Select an address for the explanation or read **Uzasadnienie** in the HTML/PDF report.

| Rule | Condition | Points |
| --- | --- | ---: |
| `failures_high` | At least N failed logins | 5 |
| `failures_medium` | At least M failed logins | 3 |
| `failures_low` | At least max(1, M − 2) failed logins | 1 |
| `invalid_accounts_many` / `invalid_accounts_some` | At least 4 / 2 distinct invalid accounts | 3 / 2 |
| `root_attempts` | At least R failed logins for `root` | 2 |
| `broad_targeting` | At least M failures and at least 3 distinct accounts observed for the IP | 2 |
| `success_after_failures` | A successful login after at least M failures from the same IP | 3 |
| `auth_limit` | sshd ended a session at MaxAuthTries | 1 |
| `probes` | At least 3 connections without an SSH greeting | 1 |

Only the highest matching failure tier and the highest matching invalid-account tier contribute points. **High** starts at 5 points, **Medium** at 2 and **Low** covers 0–1. Only `Failed …` records count as failed logins or root attempts. An accompanying disconnect or attempt-limit message cannot count the same failure twice. Only `success_after_failures` depends on event order.

A trusted IP scores zero with reason `trusted_ip`. Failures for trusted accounts are excluded with reason `trusted_users_ignored`. An `invalid user` record with the same account name still counts.

## Limitations

- A high score means the configured thresholds were met. It needs investigation. A low score can miss distributed activity or a login with a compromised key. The scoring system uses fixed rules, with no trained model or anomaly detection.
- The analysis covers one IP within the loaded file or monitor buffer. It has no time windows or cross-IP correlation. Shared addresses and changing IPv6 addresses can affect interpretation.
- PAM authentication messages can duplicate `Failed password`, so they are excluded. Entries from fail2ban, journald `_SYSTEMD_*` metadata, audit records and RFC 5424 are outside the parser's scope.
- With `UseDNS yes`, sshd may log a hostname. The parser requires a literal IPv4 or IPv6 address.
- BSD syslog omits the year and time zone. The analyzer follows file order, even across a year boundary.
- Analysis is passive. The app does not scan networks, contact the listed addresses or change the firewall. Review any exported Fail2ban script manually.


## Data and privacy

Imported log contents stay in the open tab's memory. The following items can persist or leave the tab.

| Item | Contents | Destination |
| --- | --- | --- |
| Analysis history | File name and summary counts, up to 90 entries | `localStorage` key `system-guard-history-v1` |
| Blocklist | Manually added IP addresses | `system-guard-blocklist-v1` |
| Policy | Risk thresholds, trusted IPs and usernames | `system-guard-policy-v1` |
| Alert settings | Notification permission, recipient email address and Slack preference | `system-guard-alerts-v1` |
| Monitor settings | Local monitor URL and polling interval | `system-guard-monitor-v1` |
| Slack webhook URL | Value entered in the form | Current tab memory only, cleared when the tab closes |
| CSV export | Visible events, **including raw sshd records** | Downloaded file |
| HTML/PDF report | File name, summary, ranked IPs, account names and blocklist, without raw records | Download or print dialog |
| Fail2ban script | Blocklist | Downloaded `.sh` file for manual review |
| Slack alert | File name and high-risk IPs | External webhook, only after configuration and explicit consent |
| Email alert | Counts and high-risk IPs | `mailto:` draft in your email client. You send it yourself. |

The five `system-guard-…` keys persist in this browser without automatic expiry. Clear the site data to remove them, including the recipient address. For a demo, use the built-in examples or [fixtures](fixtures/) and leave the Slack webhook and email fields blank. The [demo data test](tests/demo-data.test.mjs) checks the use of fictional accounts and documentation address ranges.

## Live log monitor

The [monitor](scripts/ssh-monitor.mjs) needs read access to the selected file. Try the sample first.

```bash
pnpm monitor -- --file fixtures/ssh-auth.log --from-start
```

For an authorized local log, run `pnpm monitor -- --file /var/log/auth.log` with an account that can already read it. In the panel, select **Uruchom odczyt** (start reading). The default endpoint is `http://127.0.0.1:8789/events`.

| Source state | Response from `/events` | Panel status |
| --- | --- | --- |
| Readable file with no new lines | HTTP 200, `lines: []`, `error: null` | `aktywny` (active) |
| Removed, unavailable after rotation, or unreadable | HTTP 200, `lines: []`, error such as `ENOENT` | `błąd` (error) |
| Monitor unavailable | Connection failure or non-2xx response | `błąd` (error) |

The monitor serves up to 500 lines per request in file order. The `pending` count shows how many are waiting. It retains the latest 5,000 sshd lines. The `dropped` count reports older lines discarded since the previous response. Reading `/health` leaves that count intact.

For example, 5,000 lines take ten full responses. With 5,001 lines already queued, the first response starts at line two and reports `dropped: 1`. The dashboard warns when the monitor discards lines.

The agent listens on `127.0.0.1` and only reads the selected file. It leaves the log and firewall unchanged. By default, browser requests are limited to local HTTP origins on `localhost` or `127.0.0.1`. The monitor rejects other origins with HTTP 403 and foreign `Host` headers with HTTP 421. If you explicitly trust a different dashboard origin, `--allow-origin` can grant it access to the log, including IPs, account names and any file paths in errors.

## Fail2ban

After reviewing the evidence, add verified addresses to the local blocklist and download the generated script. Check each IP and confirm the `sshd` jail name matches your server before running any commands. The app never runs the script automatically.

## Tests and coverage

```bash
pnpm test
pnpm test:coverage
pnpm lint
pnpm build
```

The Node test suite covers log formats, scoring, CORS, DNS rebinding protection, buffering and the distinction between an idle log and a missing source. The coverage report includes [lib/](lib/) and [scripts/ssh-monitor.mjs](scripts/ssh-monitor.mjs). The tests stop the monitor subprocess with SIGINT so V8 can write coverage data.

The aggregate excludes test files and the [React view](app/page.tsx). The Node runner never loads the view, so it has no entry in the coverage report. The project's recorded UI checks were manual.
