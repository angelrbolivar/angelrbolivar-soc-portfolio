# Security and troubleshooting portfolio

Angel Rodriguez Bolivar. I work in Tier 1 IT support, after 2 years 9 months at Remitly (via Sutherland) doing KYC and identity verification, including 1 year 10 months in fraud operations. These projects show how I investigate a problem, check the evidence and write it up.

**Looking for:** IT support with identity work, and technical support at software companies.

## Main projects

### 1. Attack monitoring with Microsoft Sentinel

I exposed a Windows machine in Azure to the internet, set up three alert rules and investigated the largest attack. One address made **728 failed logins across 8 accounts in about an hour**. I found no successful login from any attacking address.

[Investigation](labs/azure-sentinel/investigation-honeypot-bruteforce.md) · [Lab setup](labs/azure-sentinel/README.md) · [Alert rules (KQL)](detections/kql-brute-force-rules.md) · [Response playbook](playbooks/brute-force-rdp.md)

![Attack sources by location](labs/azure-sentinel/screenshots/attack-map-geoip.png)

> The lab follows Josh Madakor's Cyber Home Lab. The KQL was first drafted with AI help, then I adapted, tested and deployed it.

### 2. Fraud alert dashboard (Python, Flask, SQLite)

A small web app that checks simulated transfers against fraud rules, puts the most serious alerts first and records each decision. The first version rated most alerts High, so the ranking was useless. Working with AI tools, I traced it to the rule logic and biased test data. With the same demo values, the fix takes High alerts from about 76% to about 30%.

[Code and write-up](alert-triage-dashboard/)

![Alert queue](alert-triage-dashboard/screenshots/queue.png)

> My CS50x final project, later improved for this portfolio. I wrote the original logic, with Grok and Claude as AI help. The rules, thresholds and data are invented for this demo.

### 3. Tracing a phishing attack in Splunk

A simulated case from Blue Team Labs Online. I followed one phishing email from the download to stolen domain credentials, using each finding to choose the next search. The write-up includes the searches that returned nothing.

[Investigation](labs/Splunkit/readme.md)

## Identity work

My Microsoft Entra ID lab has its own repository: [identity-ops-lab](https://github.com/angelrbolivar/identity-ops-lab). It covers MFA, Conditional Access, temporary admin rights, onboarding and offboarding.

## Practice labs

[Endpoint investigation](labs/LetsDefend/EDR/readme.md) · [Splunk triage](labs/tryhackme/alert-triage-with-splunk/) · [Elastic triage](labs/tryhackme/alert-triage-with-elastic/) · [Alert triage](labs/tryhackme/soc-l1-alert-triage/) · [Alert reporting](labs/tryhackme/soc-l1-alert-reporting/) · [Workbooks](labs/tryhackme/soc-workbooks-and-lookups/) · [Windows Firewall](labs/windows-firewall/readme.md)

## Certifications

CompTIA Security+ (SY0-701) · Google Cybersecurity Professional Certificate · ISO 27001 · Harvard CS50x · TryHackMe SOC Level 1

English C2, native Spanish. Barranquilla, Colombia. [LinkedIn](https://linkedin.com/in/angel-rodriguez-bolivar-3a6166361)
