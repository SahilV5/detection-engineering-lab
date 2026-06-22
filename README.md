# Detection Engineering Lab — Sigma Rules

A portfolio of **vendor-neutral Sigma detection rules** mapped to MITRE ATT&CK, each validated against **real-world attack telemetry**. Rules are written once in platform-agnostic YAML, convert cleanly to multiple SIEM query languages (Elastic, Splunk, Sentinel), and are live-fire tested against the [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) dataset using [Zircolite](https://github.com/wagga40/Zircolite).

**7 detection rules · 5 ATT&CK tactics · 54 confirmed detections across 37,364 real events**

---

## Why this repo

A detection rule you can't demonstrate is just a claim. Every rule here was run against genuine adversary telemetry and confirmed to fire — no untested logic. The repo is built around the real detection-engineering workflow:

1. **Write** the detection once in vendor-neutral Sigma YAML.
2. **Validate** syntax and ATT&CK mapping with `sigma check`.
3. **Convert** to the target SIEM's query language with `sigma convert` (the backend translates the syntax; the pipeline maps the field names).
4. **Live-fire test** the rule against real EVTX attack samples with Zircolite and confirm a true positive.
5. **Document** the technique, the telemetry it depends on, and the validation result.

The entire validation pipeline runs on **macOS (Apple Silicon)** — no Windows lab required — by replaying captured EVTX attack samples through Zircolite.

---

## Detection coverage

| Rule | ATT&CK Technique | Tactic(s) | Severity | Detections | Validation |
|------|------------------|-----------|----------|-----------:|------------|
| Windows Event Log Cleared | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | Defense Evasion | High | 24 | Zircolite / EVTX-ATTACK-SAMPLES |
| LSASS Credential Dumping | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Credential Access | High | 9 | Zircolite / EVTX-ATTACK-SAMPLES |
| Office Application Spawning a Command Shell | [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Execution | High | 1 | Zircolite / EVTX-ATTACK-SAMPLES |
| Encoded PowerShell Command Execution | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Execution | High | 1 | Zircolite / EVTX-ATTACK-SAMPLES |
| Registry Run Key Persistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Persistence, Privilege Escalation | Medium | 12 | Zircolite / EVTX-ATTACK-SAMPLES |
| New Windows Service Installation | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Persistence, Privilege Escalation | Low | 4 | Zircolite / EVTX-ATTACK-SAMPLES |
| Scheduled Task Creation | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Execution, Persistence, Privilege Escalation | Low | 3 | Zircolite / EVTX-ATTACK-SAMPLES |

**All 7 rules matched (100% coverage) — 54 total detections.**

### ATT&CK tactic coverage

| Tactic | Techniques | Detections |
|--------|:----------:|-----------:|
| Defense Evasion | 1 | 24 |
| Persistence | 3 | 19 |
| Privilege Escalation | 3 | 19 |
| Credential Access | 1 | 9 |
| Execution | 3 | 5 |

> _Screenshot: full Zircolite run — detection table + ATT&CK coverage chart_
>
> `![Zircolite detection results](docs/zircolite-results.png)`

---

## Validation methodology

Each rule passes two levels of validation:

**1. Logic validation** — `sigma check` confirms valid syntax, required fields, and correct ATT&CK tagging. `sigma convert` confirms the rule produces a working query for the target SIEM.

**2. Live-fire validation** — Zircolite replays the rule's Sigma logic against 278 EVTX files (37,364 events) of captured adversary activity from EVTX-ATTACK-SAMPLES. A detection here is a confirmed **true positive** against real attack telemetry — the same behavior the rule is designed to catch, observed firing in real Windows event logs.

This is purple-team validation in miniature: the EVTX samples represent the red-team emulation of an ATT&CK technique, and each rule is the blue-team detection confirming it's caught.

---

## Write once, deploy anywhere

Sigma keeps rules portable by factoring every environment-specific detail out of the rule and into the conversion pipeline. The same YAML deploys to any SIEM. Example — the Encoded PowerShell rule core:

```yaml
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains: '-enc'
    condition: selection
```

Converts to **Elastic Lucene**:

```
EventID:1 AND (Image:*\\powershell.exe AND CommandLine:*\-enc*)
```

…and to **Splunk SPL**:

```
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
Image="*\\powershell.exe" CommandLine="*-enc*"
```

One rule, multiple dialects, zero rewriting. The **backend** translates the query language; the **pipeline** maps the field names to each platform's schema.

---

## Repository structure

```
detection-engineering-lab/
├── rules/
│   ├── clear_event_logs.yml
│   ├── lsass_credential_dumping.yml
│   ├── office_spawning_shell.yml
│   ├── encoded_powershell.yml
│   ├── registry_run_key.yml
│   ├── new_service_install.yml
│   └── scheduled_task_creation.yml
├── docs/
│   └── (validation screenshots)
└── README.md
```

---

## Reproduce the validation

```bash
# 1. Set up sigma-cli in an isolated environment
python3 -m venv venv
source venv/bin/activate
pip install sigma-cli
sigma plugin install elasticsearch     # backend for query conversion
sigma plugin install sysmon            # pipeline for field mapping

# 2. Validate rule syntax and ATT&CK tagging
sigma check rules/

# 3. Convert to a SIEM query language (example: Elastic Lucene)
sigma convert -t lucene -p sysmon rules/

# 4. Live-fire validation against real attack telemetry
#    (requires Zircolite + EVTX-ATTACK-SAMPLES cloned locally)
cd Zircolite
python3 zircolite.py --evtx EVTX-ATTACK-SAMPLES --ruleset ../rules
```

---

## Skills demonstrated

- **Detection engineering** — authoring Sigma rules with tuned selection/filter logic to balance detection sensitivity against false-positive noise
- **MITRE ATT&CK** — mapping detections across the tactic → technique → sub-technique hierarchy and reasoning about coverage gaps
- **SIEM tooling** — Sigma conversion to Elastic, Splunk, and Sentinel query languages
- **Detection validation** — live-fire testing against real adversary telemetry (purple-team methodology)
- **Windows telemetry** — Sysmon event IDs, Windows Security/System event channels, and the audit-policy dependencies behind them

---

## Author

**Sahil Vora** — [github.com/SahilV5](https://github.com/SahilV5)

_Rules follow the [Sigma specification](https://github.com/SigmaHQ/sigma). ATT&CK technique mappings reference the [MITRE ATT&CK](https://attack.mitre.org/) framework._
