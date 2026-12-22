# What security co-op postings ask for

Collected 2026-12-22. Sample: **22 Canadian student/junior security (and security-adjacent cloud) postings** for
Winter and Summer 2027, Toronto/Ontario first. Each posting's text was downloaded and searched with regular
expressions; a tool counts once per posting.

**Read this as a rough guide, not statistics.** The sample is small and hand-picked. One TD posting was only
available as a short summary, and the CDPQ posting is in French, so both under-count. The three KPMG postings share a
lot of text. Several Winter 2027 roles are already closed; they are here to show what employers ask for.

## Named tools and skills

| Tool / skill | Postings (of 22) | Used in AgentGuard? |
|---|---:|---|
| Any scripting or programming | 10 | Yes |
| Risk / compliance / governance | 10 | Yes: NIST CSF mapping and a risk register in the threat model |
| Networking (TCP/IP, firewalls) | 10 | Partly: loopback-only HTTP proxy, Origin/Host checks |
| Incident response | 12 | Yes: alert triage playbook for the logs |
| **Python** | 7 | **Yes: the whole project** |
| **NIST** (CSF, 800-series) | 7 | **Yes: `docs/nist-csf.md`** |
| IAM / access control | 7 | Partly: per-tool allow/deny and argument limits |
| Vulnerability management | 6 | Partly: dependency audit in CI |
| **SIEM (any product)** | 5 | **Yes: JSON logs built for ingestion** |
| SOC 2 / CIS / PCI | 5 | No |
| SQL | 4 | Only in tests (Sigma rules run as SQL over real logs) |
| **MITRE ATT&CK** | 4 | **Yes: ATT&CK and ATLAS IDs on every rule** |
| Azure | 4 | Only through the Sentinel query |
| Linux | 4 | CI runs on Linux as well as Windows |
| Power BI / dashboards / Excel | 4 | No, deliberately |
| **Microsoft Sentinel** | 3 | **Yes: KQL queries** |
| EDR / XDR / Defender | 3 | No |
| **CI/CD** | 3 | **Yes: GitHub Actions** |
| **Docker / containers** | 3 | **Yes: Dockerfile, built in CI** |
| PowerShell | 3 | No |
| **Splunk** | 2 | **Yes: search and ingestion config** |
| Terraform / Kubernetes | 2 each | No: nothing here to deploy |
| ISO 27001, threat intel, Git | 2 each | Git only |
| SAST/SCA, OWASP, Burp/ZAP, threat modeling | 1 each | SAST, SCA, OWASP and threat modeling: yes |
| Elastic, Nessus/Tenable, AWS | 1 each | Log field names follow Elastic Common Schema |
| Wazuh, Sigma, secret scanning | 0 | Sigma and secret scanning only, see below |

Communication (17), documentation (9), cloud (13) and AI (13) also matched, but the AI and cloud hits are often company
boilerplate ("we use AI to screen applications"), so I do not treat them as skill counts.

## What this decided

- **Build around the most common named tools:** Python, SIEM (Sentinel and Splunk), MITRE ATT&CK, NIST, CI/CD, Docker.
- **Sigma stays even though no posting names it.** It lets one detection rule generate both the Splunk and the Sentinel
  query, so the two cannot drift apart. It is not a resume headline.
- **Semgrep, CodeQL, pip-audit and Gitleaks run in CI** because a security tool should pass its own checks. The
  application-security posting asks for SAST/SCA experience.
- **Left out:** Wazuh, Terraform, Kubernetes, Power BI. They have no real job in this project.

## Role types that turned up

| Type | Examples | What they stress |
|---|---|---|
| SOC / security operations | RBC, CIBC, TD, BMO, QuadReal, J.D. Irving, Questrade, IBM X-Force, KPMG IR | Monitoring, triage, incident response, SIEM, networking |
| Application security / DevSecOps | Kinaxis, BDO DevOps, TD DevOps | SAST/SCA, OWASP Top 10, CI/CD, Python, Docker |
| Cloud security | BDO Cyber Cloud Security, IBM consulting | Azure/AWS/GCP, IAM, NIST, containers |
| GRC / risk | TMX, KPMG Risk Services, Mackenzie, PCL | NIST CSF, ISO 27001, CIS Controls, writing |

## Postings

"Posted / closes" is what the page showed on 2026-12-22. Aggregator dates can be wrong, so check the employer's site.

| Employer | Role | Location | Posted / closes | Link |
|---|---|---|---|---|
| BMO | Junior Cybersecurity Intern, Summer 2027 | Toronto | 2026-11-30 / **2026-12-27** | [Workday](https://bmo.wd3.myworkdayjobs.com/en-US/External/job/Junior-Cybersecurity-Intern--Summer-2027--Co-op-Internship----4-Months_R260031623-1) |
| RBC | Cyber Security Analyst, Summer 2027 (8-12 mo) | Toronto | 2026-12-14 / **2027-01-17** | [Workday](https://rbc.wd3.myworkdayjobs.com/RBCEARLYTALENT1/job/TORONTO-Ontario-Canada/XMLNAME-2027-Summer-Student-Opportunities-Technology---Operations---Cyber-Security-Analyst--8-12-Months_R-0000194771-2) |
| Ontario Energy Board | Co-op, Cybersecurity & Digital Enablement | Toronto | - / **2027-01-15** | [OEB](https://careers.oeb.ca/job/Toronto-Co-op-Student%2C-Cybersecurity-&-Digital-Enablement-ON-M4P-1E4/1291834547/) |
| Mackenzie Investments | Summer Intern, Cybersecurity, Tech Risk | Toronto | 2026-12-13 / **2027-01-24** | [freehire](https://freehire.me/jobs/summer-intern-2027-cybersecurity-tech-risk-fulfillment-toronto-office-mackenzie-financial-corporation-2ibarziq) |
| Deloitte | T&T Cyber Co-op/Intern 2027 | Several, incl. Toronto | - / **2027-01-18** | [Big4Events](https://www.big4events.com/jobs/deloitte-cyber-co-op-intern-2027-multi-136083) |
| IBM | Cyber Security Consultant Intern (12 mo) | Canada, incl. Toronto | 2026-12-18 / - | [freehire](https://freehire.me/jobs/cyber-security-consultant-intern-may-2027-12-months-ibm-tqucnxkk) |
| IBM | X-Force Incident Response Intern (4 mo) | Canada, incl. Toronto | 2026-12-18 / - | [freehire](https://freehire.me/jobs/x-force-incident-response-consultant-intern-may-2027-4-months-ibm-jjs6o74r) |
| Questrade | Junior Cybersecurity Specialist, IR (contract) | Toronto | 2026-11-22 / - | [Greenhouse](https://job-boards.greenhouse.io/questrade/jobs/4504815009) |
| Kinaxis | Application Security Analyst Co-op | Ottawa | - / - | [Simplify](https://simplify.jobs/p/d0e6d23f-edb5-4231-9dde-5094b88b14a7/Application-Security-Analyst-Co-op-Intern) |
| TMX Group | Junior GRC Analyst Intern, Winter 2027 | Toronto | 2026-11-02 / - | [newgrad.ai](https://newgrad.ai/jobs/junior-grc-analyst-intern-d54ca633) |
| CIBC | Information Security Analyst, Winter 2027 | Toronto | 2026-10-15 / closed | [freehire](https://freehire.me/jobs/information-security-analyst-winter-2027-co-op-cibc-m53b5ktt) |
| TD | Cyber Security Co-op, Winter 2027 | Toronto | 2026-09-08 / closed | [freehire](https://freehire.me/jobs/cyber-security-co-op-intern-winter-2027-td-bank-zroo3puo) |
| TD | Cloud & DevOps Intern | Toronto | 2026-09-13 / closed | [freehire](https://freehire.me/jobs/cloud-devops-intern-azure-ci-cd-td-sgqhg7xu) |
| QuadReal | Cyber Security, Winter 2027 | Toronto | 2026-09-09 / closed | [freehire](https://freehire.me/jobs/cyber-security-winter-2027-toronto-co-op-internship-4-months-quadreal-edzxnqxa) |
| BDO | Cyber Cloud Security, January 2027 | Toronto | 2026-09-14 / closed | [freehire](https://freehire.me/jobs/co-op-or-intern-cyber-cloud-security-january-2027-bdo-canada-7bvtvwnl) |
| BDO | DevOps Engineer, January 2027 | Canada | 2026-09-14 / closed | [freehire](https://freehire.me/jobs/co-op-or-intern-devops-engineer-january-2027-bdo-canada-reitrwdm) |
| J.D. Irving | Security Analyst Student, Winter 2027 | Saint John, NB | 2026-09-23 / closed | [freehire](https://freehire.me/jobs/security-analyst-student-winter-2027-j-d-irving-limited-wahlcsll) |
| PCL Construction | Cybersecurity Student | Edmonton | - / - | [PCL](https://careers.pcl.com/job/Edmonton-Cybersecurity-Student-AB/1453411800/) |
| CDPQ | Stagiaire, Cybersécurité (French) | Montréal | 2026-12-15 / - | [Workday](https://cdpq.wd10.myworkdayjobs.com/CDPQ-recrutement-universitaire/job/Montreal/Stagiaire--Cyberscurit--ds-mai-2027-_R05247) |
| KPMG | Cyber Security Intern (needs French) | Québec | 2026-12-07 / - | [freehire](https://freehire.me/jobs/qc-internship-cyber-security-2027-careers-kpmg-ca-urmxzjsf) |
| KPMG | Incident Response Intern (needs French) | Québec | 2026-12-07 / - | [freehire](https://freehire.me/jobs/qc-intern-cybersecurity-incident-response-2027-careers-kpmg-ca-udttjzgb) |
| KPMG | Risk Services Cyber Intern (needs French) | Québec | 2026-12-07 / - | [freehire](https://freehire.me/jobs/qc-risk-services-intern-cyber-security-2027-careers-kpmg-ca-5rl74ll7) |
