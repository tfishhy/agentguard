# How AgentGuard relates to NIST CSF 2.0

This is a mapping of features to outcomes, not a compliance claim. A tool can support an outcome; only an organisation can
meet it. Reference: [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework).

| Outcome | What AgentGuard adds | What it does not cover |
|---|---|---|
| **ID.AM-02** Software and services are inventoried | `tools list` shows each server's tools and fingerprints | Servers not behind AgentGuard |
| **ID.RA-05** Threats and impacts inform risk | Risk register in the [threat model](threat-model.md) | Your organisation's own assessment |
| **PR.AA-05** Access is limited to what is needed | Per-tool block, approval, path and host limits | User accounts and roles |
| **PR.DS-02** Data in transit is protected | Secrets redacted from results and blocked in calls | Encryption |
| **PR.PS-04** Log records are generated | One JSON record per message, hash-chained | Storage and retention |
| **PR.PS-06** Secure development practices | Tests, SAST, dependency and secret scanning in CI | - |
| **DE.CM-09** Software and its data are monitored | Every MCP message is inspected | Activity outside MCP |
| **DE.AE-02** Suspicious events are analysed | Severity, reason, OWASP and MITRE tags | Human analysis |
| **DE.AE-03** Information is correlated | Session ID; Sigma, Splunk and Sentinel queries | Correlation with other sources |
| **RS.MA-02** Incidents are triaged | [Triage steps](../siem/README.md) | An incident response plan |

Recover (RC) and most of Govern (GV) are not addressed.
