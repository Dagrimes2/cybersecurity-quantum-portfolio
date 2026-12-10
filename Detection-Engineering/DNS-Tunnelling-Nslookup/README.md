# Sigma Rule: DNS Tunnelling via Nslookup (from Phishing Unfolding)

**Date:** 2026-12-10 · **Status:** experimental, tested against labelled synthetic events (31/31 events + 6/6 hosts pass)
**Built from:** the draft SPL in the Phishing Unfolding case study → [Phishing Unfolding case study](../../SOC-Investigations/Phishing-Unfolding/)
**Tools:** `sigma-cli` 4.1.2 + pySigma backends `splunk` and `sqlite`, pipelines `sysmon` and `splunk_windows`

---

## The idea in one breath

**The analogy:** smuggling a letter out of a prison by writing one sentence at a time on the *return address* of postcards. Each postcard looks normal. Read the return addresses in order and you get the letter.

DNS tunnelling does the same thing: the attacker base64-encodes the stolen archive, cuts it into chunks, and looks up `<chunk>.attacker-domain.io`. The lookup goes out through DNS (rarely blocked), reaches the attacker's name server, and the chunk *is* the data. In Phishing Unfolding, that was 10 × `nslookup <chunk>.haz4rdw4re.io` from the attacker's PowerShell.

**What gives it away:** the first part of the hostname (the **label**) is a long run of encoded characters that no human would type.

---

## Why Sigma

| Term | Meaning |
| --- | --- |
| **Sigma** | A vendor-neutral YAML format for detection rules. Write once, convert to Splunk SPL, Elastic, Sentinel KQL, QRadar and so on |
| **pySigma / sigma-cli** | The Python library and command-line tool that validate and convert rules |
| **Backend** | The converter for one SIEM language (`splunk`, `sqlite`, …) |
| **Pipeline** | Field and log-source mapping for one data source (`sysmon` turns `process_creation` into Sysmon Event ID 1) |
| **Correlation rule** | A Sigma rule that counts or links *other* rules' matches (here: ≥3 matches per host in 5 minutes) |
| **Label** | One dot-separated part of a hostname. In `abc.haz4rdw4re.io` the first label is `abc`. DNS allows up to 63 characters per label |

Writing it as Sigma instead of raw SPL means the same detection works in any SIEM I end up using.

---

## The loop: `SPOT → SHAPE → SPLIT → STRESS → SHIP`

| Step | What I did | Ask yourself |
| --- | --- | --- |
| **SPOT** | Pulled the behaviour from the case study: nslookup, a long encoded first label, a burst from one PID | What did the attacker do that normal users never do? |
| **SHAPE** | Wrote it as a Sigma `process_creation` rule: image + command-line regex | Which log has this, and which fields? |
| **SPLIT** | Two rules: a *single-event* rule (medium) and a *burst* correlation (high) | Is one event enough, or does the pattern need volume? |
| **STRESS** | Built labelled test events (attack, attacker variants, benign lookups, an evasion attempt) and ran the converted query against them | What should match? What must not? What will it miss? |
| **SHIP** | Validated with `sigma check`, converted to SPL, wrote down limitations | Could another analyst deploy and tune this from the notes alone? |

---

## Rule 1: single event (`level: medium`)

```yaml
title: Potential DNS Tunnelling Via Nslookup With Long Encoded Subdomain
id: 80ee1aec-60f3-455c-be01-0cdf47babca8
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\nslookup.exe'
        - OriginalFileName: 'nslookup.exe'
    selection_label:
        CommandLine|re: '(?i)\s"?[a-z0-9+/=]{25,}\.[a-z0-9]'
    condition: all of selection_*
level: medium
```

**Reading the regex** `(?i)\s"?[a-z0-9+/=]{25,}\.[a-z0-9]`:

| Piece | Means |
| --- | --- |
| `(?i)` | Case-insensitive (base64 mixes cases) |
| `\s"?` | Starts a new argument, possibly quoted |
| `[a-z0-9+/=]{25,}` | 25+ characters from the base64 / base32 / hex alphabet. **No hyphens or underscores**, so real hostnames like `internal-app-1234567890.us-east-1.elb.amazonaws.com` don't match |
| `\.[a-z0-9]` | Followed by a dot and more hostname, so it's a domain label and not some other long argument |

**Two design choices that came out of testing:**
1. **`OriginalFileName` as well as `Image`.** If the attacker copies nslookup to `C:\Users\Public\svc.exe`, the path changes but the PE header's original name doesn't.
2. **The regex matches the argument, not the word "nslookup".** My first version required `nslookup` in the command line, so a renamed binary slipped through. Writing the renamed-binary test case caught it.

## Rule 2: burst correlation (`level: high`)

```yaml
title: DNS Tunnelling Burst - Repeated Nslookup Queries With Encoded Subdomains From One Host
id: 188fd079-165e-4d77-a90e-27d0c0f6e5a6
correlation:
    type: event_count
    rules:
        - 80ee1aec-60f3-455c-be01-0cdf47babca8
    group-by:
        - Computer
    timespan: 5m
    condition:
        gte: 3
level: high
```

One odd lookup can be a fluke (a CDN hash hostname). Three or more from one host in five minutes is data leaving in chunks.

---

## Converted to Splunk

```bash
sigma convert -t splunk -p sysmon -p splunk_windows rules/
```

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image="*\\nslookup.exe" OR OriginalFileName="nslookup.exe")
| regex CommandLine="(?i)\\s\"?[a-z0-9+/=]{25,}\\.[a-z0-9]"

| bin _time span=5m
| stats count as event_count by _time Computer
| search event_count >= 3
```

The first two lines are Rule 1 on their own. The whole block is Rule 2.

> **Field names differ by environment.** The TryHackMe sim used ECS-style fields (`process.name`, `process.command_line`, `host.name`), not Sysmon's (`Image`, `CommandLine`, `Computer`). In a real deployment, pick the pipeline that matches your data, or write a small field-mapping pipeline.

---

## How it was tested

`test_rules.py` converts both rules with the **SQLite backend**, loads labelled Sysmon-style events into an in-memory table, runs the queries and compares the result with what each event *should* do.

The attack events rebuild the scenario's shape: a real ZIP of two files named like the stolen ones, base64-encoded (it starts with `UEsDB`, just like the scenario), split into 10 labels and sent from one host 1.6 s apart.

| Group | Cases | Result |
| --- | --- | --- |
| Scenario exfil burst | 10 chunks (9 × 42 chars, last one 34) | ✅ all match · ✅ burst alert, 10 events |
| Attacker variants | base32 + `-type=txt` · hex label · renamed binary | ✅ all match |
| Benign lookups | plain domain · MX · long AWS ELB name · DKIM selector · reverse lookup · interactive mode · `ping` with an encoded name | ✅ none match |
| Known false positive | one CDN-style 28-char hex hostname | ✅ Rule 1 fires (expected) · ✅ Rule 2 doesn't |
| Evasion | 10 × 20-char chunks | ✅ correctly *not* caught; documented below |
| **Total** | **31 events, 6 hosts** | **ALL TESTS PASSED** |

> **Honest limit:** every event was built by hand to look like the scenario. That shows the logic is right, not that the false-positive rate is low. The next step is running it against a real week of Sysmon logs.

---

## What it misses (and what would catch it)

| Gap | Why | Covers it |
| --- | --- | --- |
| Chunks under 25 characters | Below the threshold; the attacker just sends more queries | A DNS-log rule: many unique subdomains of one parent domain per host |
| `Resolve-DnsName`, .NET DNS calls, custom tools | No nslookup process is created | DNS server logs or Sysmon **Event ID 22** (DNSEvent) |
| Burst split across a 5-minute bucket | `bin span=5m` uses fixed buckets, not a sliding window | Use `streamstats time_window=5m` in Splunk, or a lower threshold |
| Hyphen or underscore encodings (base64url) | Left out of the character set to avoid cloud-hostname false positives | A separate, entropy-based rule |
| The scenario's own short final chunk (`RmYjEyNGZiMTY1NjZlfQ==`, 22 chars) | Under 25 | Caught by the burst anyway, since the other chunks are long |

---

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `sigma check` → `Failed to load MITRE ATT&CK data: HTTP Error 403` | The validator downloads ATT&CK data and the network blocked it | `sigma check -x attacktag -x namespace_tag rules/`, then check the tags by hand |
| `sigma convert` on the correlation file alone errors | The correlation references Rule 1 by `id`, and Rule 1 isn't loaded | Convert the folder (`rules/`) so both load together |
| SQLite query error `no such function: REGEXP` | SQLite has no regex built in | In Python: `db.create_function("REGEXP", 2, lambda p, s: re.search(p, s) is not None)` |
| Splunk returns nothing on the THM data | The sim uses ECS field names | Map `CommandLine` → `process.command_line`, `Image` → `process.executable` and so on, or use a matching pipeline |

---

## Commands to rebuild it

```bash
pip install sigma-cli pySigma-backend-splunk pySigma-backend-sqlite pySigma-pipeline-sysmon
sigma check --fail-on-issues -x attacktag -x namespace_tag rules/
sigma convert -t splunk -p sysmon -p splunk_windows rules/
python3 test_rules.py        # expect: ALL TESTS PASSED
```

---

## ⚡ 60-second card

```
WHAT     DNS tunnelling = data chunks hidden as subdomains: nslookup <base64>.evil.io
SPOT     first label 25+ chars of [a-z0-9+/=]  (no - or _ → skips cloud hostnames)
RULE 1   process_creation: (Image ends \nslookup.exe OR OriginalFileName nslookup.exe) AND regex → medium
RULE 2   correlation event_count ≥3 per Computer in 5m → high
TEST     sqlite backend + labelled events: TP burst, variants, benign, known FP, evasion → 31/31
MISSES   short chunks · Resolve-DnsName/.NET (use Sysmon EID 22) · base64url · bucket edges
LOOP     SPOT → SHAPE → SPLIT → STRESS → SHIP
```
