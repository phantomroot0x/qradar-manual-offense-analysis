# IBM QRadar — Manual Offense & Log Analysis

**A SOC Analyst Training Project | Week 6**

A practical security operations exercise focused on manually investigating, correlating, classifying, and prioritizing security offenses using sample IBM QRadar offense and event data.

<p align="center">
  <img src="https://img.shields.io/badge/Focus-SOC%20Operations-0A7B83?style=for-the-badge" alt="SOC Operations">
  <img src="https://img.shields.io/badge/SIEM-IBM%20QRadar-161B22?style=for-the-badge" alt="IBM QRadar">
  <img src="https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-EA580C?style=for-the-badge" alt="MITRE ATT&CK">
  <img src="https://img.shields.io/badge/Project-Completed-238636?style=for-the-badge" alt="Completed">
</p>

---

## Project Overview

This project demonstrates a structured approach to investigating security offenses in an IBM QRadar SIEM environment.

Instead of relying only on offense names, severity scores, or automated alerts, the investigation examines the underlying event evidence to understand what happened, how the activity developed, which systems were involved, and whether the available telemetry supports a compromise assessment.

The analysis uses a five-question investigation method:

1. **Trigger:** What detection rule or event generated the offense?
2. **Timeline:** How did the activity develop over time?
3. **Entities:** Which source, destination, accounts, and systems were involved?
4. **Technique:** Which attacker behavior or MITRE ATT&CK technique fits the evidence?
5. **Evidence:** What confirms or weakens the compromise hypothesis?

The exercise covers four sample security offenses and includes classification worksheets, response recommendations, a Tier-2 escalation summary, comparative risk analysis, and a missing-telemetry assessment.

## Objectives

- Understand QRadar offenses and their underlying event data.
- Investigate suspicious authentication and network activity.
- Correlate security alerts with supporting log evidence.
- Identify possible brute-force attacks, command-and-control beaconing, exploitation attempts, and DNS tunneling.
- Map observed behaviors to MITRE ATT&CK.
- Assess confidence and distinguish confirmed activity from unverified impact.
- Recommend containment, investigation, and escalation actions.
- Identify missing telemetry that would improve investigation accuracy.

## Investigation Environment

| Component | Description |
|---|---|
| SIEM | IBM QRadar |
| Data | Sample QRadar offenses and event information |
| Investigation | Manual offense and log analysis |
| Detection evidence | Authentication, network-flow, DNS, IDS, and web-server logs |
| Threat framework | MITRE ATT&CK |
| Analyst approach | Five-question investigation method |

**Important:** This repository documents an analytical training exercise using sample offense data. It does not claim a production QRadar deployment or a live enterprise SOC environment.

## Offenses Investigated

### 1. Repeated Authentication Failures Against a Jump Host

**Offense ID:** `OFF-40881`

**Scenario:** Multiple authentication failures against a Tier-1 jump host, followed by a successful authentication.

| Indicator | Observed Evidence |
|---|---|
| Source IP | `10.20.4.17` |
| Destination IP | `10.20.1.55` |
| Target account | `svc_backup` |
| Failed attempts | 62 |
| Distinct usernames | 20 |
| Successful authentication | 1 |
| Duration | Approximately 4 minutes |

**Analysis:**

The source host attempted authentication against 20 different usernames. A successful authentication for `svc_backup` occurred after the failed attempts.

The combination of repeated failures and the subsequent successful login makes this more serious than an unsuccessful password-guessing attempt.

**MITRE ATT&CK Mapping:**
- `TA0006` — Credential Access
- `T1110.003` — Password Spraying
- `TA0001` — Initial Access
- `T1078` — Valid Accounts

**Recommended Response:**
- Reset or disable the affected account credentials.
- Terminate active sessions.
- Investigate the source host.
- Review post-authentication activity for lateral movement.
- Escalate to Tier-2 or incident response.

**Assessment:** High-confidence suspicious authentication campaign with a successful login. The account's subsequent activity still requires investigation.

### 2. Low-and-Slow Beaconing Activity

**Offense ID:** `OFF-40907`

**Scenario:** Regular outbound network connections from a finance workstation to an external IP address.

| Indicator | Observed Evidence |
|---|---|
| Internal host | `10.20.7.203` |
| Destination IP | `185.220.101.44` |
| Destination port | `443` |
| Reported connections | 212 |
| Approximate interval | 90 seconds |
| Observed duration | Approximately 6 hours |

**Analysis:**

The outbound connections showed a consistent interval and nearly identical data-transfer sizes.

This behavior is consistent with automated check-in activity and could indicate command-and-control beaconing. However, network-flow evidence alone cannot establish whether the activity is malicious.

Additional endpoint process attribution and threat-intelligence enrichment are required.

**MITRE ATT&CK Mapping:**
- `TA0011` — Command and Control
- `T1071.001` — Web Protocols
- `T1568.002` — Domain Generation Algorithms (candidate mapping for the preceding DNS pattern)

**Recommended Response:**
- Investigate the endpoint using EDR telemetry.
- Identify the process responsible for the connections.
- Enrich the destination IP and domain with threat intelligence.
- Search for similar beaconing behavior across other hosts.
- Apply containment if malicious activity is confirmed or risk warrants it.

**Assessment:** Medium-confidence candidate C2 beaconing. Malicious intent and impact remain unconfirmed.

### 3. Sequential Port Scanning Followed by a SQL Injection Attempt

**Offense ID:** `OFF-40922`

**Scenario:** An external source performed sequential port probing before sending a SQL injection payload to a public-facing web application.

| Indicator | Observed Evidence |
|---|---|
| External source | `203.0.113.77` |
| Target server | `198.51.100.20` |
| Target endpoint | `/products.php` |
| Probed ports | 21, 22, 23, 25, 80, 443, 3306, 3389, 8080 |
| IDS alert | Suricata SID `2024897` |
| HTTP response | `500` |

**Analysis:**

The investigation correlated sequential connection attempts with a Suricata SQL injection alert containing a `UNION SELECT` payload.

Apache access logs recorded the same request and returned HTTP 500.

The evidence confirms a SQL injection attempt reached the application, but the HTTP 500 response does not establish that data was successfully extracted or that the database returned attacker-accessible information.

Database audit logs and follow-up request analysis would be needed to establish impact.

**MITRE ATT&CK Mapping:**
- `TA0043` — Reconnaissance
- `T1595` — Active Scanning
- `TA0001` — Initial Access
- `T1190` — Exploit Public-Facing Application

**Recommended Response:**
- Block the malicious source IP.
- Review database logs for query execution.
- Investigate follow-up requests.
- Review application and WAF logs.
- Correct input handling and use parameterized queries.

**Assessment:** Confirmed attack attempt; successful exploitation and data exposure remain unconfirmed.

### 4. High-Entropy DNS Queries and Suspected DNS Tunneling

**Offense ID:** `OFF-40955`

**Scenario:** An internal engineering workstation generated a high volume of unique, high-entropy DNS TXT queries to a recently registered domain.

| Indicator | Observed Evidence |
|---|---|
| Internal host | `10.20.9.41` |
| DNS server | `10.20.0.2` |
| Parent domain | `exfil-relay.io` |
| Query type | TXT |
| Total queries | 884 |
| Observation window | Approximately 40 minutes |
| Domain age | 6 days at the time of the scenario |

**Analysis:**

The investigation identified repeated TXT queries containing unique, high-entropy subdomains.

TXT records can carry arbitrary text, making them a potential channel for encoding information within DNS requests. The high query volume, unusual subdomain patterns, and recent domain registration collectively support a strong DNS-tunneling hypothesis.

However, the offense data alone does not reveal exactly what information was transferred or establish the full impact of the activity.

**MITRE ATT&CK Mapping:**
- `TA0010` — Exfiltration
- `T1048.003` — Exfiltration Over Unencrypted/Obfuscated Non-C2 Protocol
- `T1071.004` — DNS

**Recommended Response:**
- Block or sinkhole the suspicious parent domain.
- Investigate and isolate the affected endpoint.
- Identify the process generating the DNS requests.
- Examine available DNS and endpoint telemetry.
- Hunt for similar query patterns across the network.

**Assessment:** High-confidence suspected DNS tunneling. The transferred data and actual exfiltration impact require further forensic confirmation.

---

## Comparative Risk Analysis

The project also compares Offense 1 and Offense 4.

| Area | Offense 1 | Offense 4 |
|---|---|---|
| Primary behavior | Credential guessing | Suspected DNS tunneling |
| Main risk | Unauthorized account access | Potential data exfiltration |
| Key evidence | Successful authentication | High-volume, encoded-looking TXT queries |
| Main response | Account containment and session review | DNS-channel containment and endpoint investigation |
| Main uncertainty | Post-login activity | Actual data transferred |

The comparison demonstrates why offense magnitude alone should not determine incident priority. Analysts must consider the affected asset, evidence, potential impact, and scope.

## Missing Telemetry Assessment

The analysis identifies two important sources of missing telemetry for Offense 2.

| Missing telemetry | Where to obtain it | Investigation value |
|---|---|---|
| Endpoint process attribution | EDR or endpoint agent | Identifies the process, parent process, and command line responsible for network activity |
| Threat intelligence and reputation | Threat-intelligence platform, passive DNS, WHOIS | Helps assess the reputation and history of the destination IP and domain |

This demonstrates an important SOC principle: a detection is only as useful as the evidence available to investigate it.

## Key Skills Demonstrated

- SIEM offense investigation
- Security event and log analysis
- Authentication anomaly investigation
- Network traffic behavior analysis
- IDS and web-server log correlation
- DNS activity investigation
- MITRE ATT&CK mapping
- Incident classification and confidence assessment
- Threat-intelligence enrichment requirements
- Containment and remediation recommendations
- Tier-2 escalation documentation
- Security investigation reporting

## Repository Structure

```text
qradar-manual-offense-analysis/
│
├── README.md
│
├── report/
│   └── Muhammad-Zubair-QRadar-Log-Analysis.pdf
│
├── screenshots/
│   ├── offense-01/
│   ├── offense-02/
│   ├── offense-03/
│   └── offense-04/
│
└── LICENSE
```

*The screenshot directories are placeholders. Add only genuine screenshots or supporting evidence that you are permitted to publish.*

## Project Report

The complete report contains:

- Four detailed offense investigations
- Five-question analysis worksheets
- MITRE ATT&CK mappings
- Recommended response actions
- Tier-2 ticket summary
- Comparative risk analysis
- Missing-telemetry assessment
- Final investigation summary

**Full report:** `report/Muhammad-Zubair-QRadar-Log-Analysis.pdf`

## Key Takeaways

This exercise reinforced that a SIEM alert is the beginning of an investigation, not its conclusion.

An effective SOC analyst must correlate events, reconstruct timelines, understand attacker behavior, assess confidence, identify missing evidence, and recommend proportionate response actions.

The most important lesson is to distinguish between suspicious activity, a confirmed attack attempt, successful compromise, and confirmed impact.

---

**Author:** Muhammad Zubair  
**GitHub:** [@phantomroot0x](https://github.com/phantomroot0x)  
**LinkedIn:** [Muhammad Zubair](https://www.linkedin.com/in/muhammad-zubair-a30395309)

*Personal cybersecurity learning project — SOC Analyst Training.*
