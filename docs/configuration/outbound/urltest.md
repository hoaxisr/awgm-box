### Structure

```json
{
  "type": "urltest",
  "tag": "auto",
  
  "outbounds": [
    "proxy-a",
    "proxy-b",
    "proxy-c"
  ],
  "url": "",
  "interval": "",
  "tolerance": 0,
  "idle_timeout": "",
  "interrupt_exist_connections": false
}
```

### Fields

#### outbounds

==Required==

List of outbound tags to test.

#### url

The URL to test. `https://www.gstatic.com/generate_204` will be used if empty.

#### interval

The test interval. `3m` will be used if empty.

#### tolerance

The test tolerance in milliseconds. `50` will be used if empty.

#### idle_timeout

The idle timeout. `30m` will be used if empty.

#### interrupt_exist_connections

Interrupt existing connections when the selected outbound has changed.

Only inbound connections are affected by this setting, internal connections will always be interrupted.

#### bandwidth_test

Optional download check for `urltest` and `fallback` groups in awgm-box.
Omit this object to use latency checks alone.

```json
"bandwidth_test": {
  "url": "https://example.org/sample.bin",
  "min_kbps": 1000,
  "max_bytes": 262144,
  "timeout": "8s",
  "interval": "5m"
}
```

Supply an HTTP(S) file at least `max_bytes` long. Each probe requests the
first 16 KiB to 4 MiB (set by `max_bytes`). The effective download rate in
decimal kbit/s includes connection setup and the complete sample transfer.
Redirects, short responses, errors and timeouts (1–60 seconds) fail the check.

After latency testing, the active TCP member and up to two other reachable
members are sampled sequentially. Groups share one download slot so their
checks cannot compete for bandwidth. Waiting for the slot does not count
toward the transfer timeout or measured rate. Candidates rotate across rounds, with a
separate interval of 30 seconds to 24 hours between rounds. Idle groups
and paused networks skip rounds. Among reachable paths the group prefers a passing
sample, then an untested path, then one below threshold. Within each set
URLTest retains its RTT tolerance and Fallback retains its configured
order. If all downloads fail, reachable members can still carry traffic.

A manual `POST /proxies/{name}/bandwidth` through the Clash API shares
the same slot. It returns HTTP 429 if a check is in progress. Otherwise
it downloads 128 KiB from Cloudflare through the requested outbound and
returns the rate in `kbps`. Manual checks do not change group selection.
