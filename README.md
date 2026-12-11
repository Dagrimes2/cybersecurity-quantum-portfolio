# Cybersecurity & Quantum Security Portfolio

Hands-on investigations and assessments, written up the way I'd hand them to a team: evidence first, then the verdict, then the fix.

| Area | Case study | What it shows |
| --- | --- | --- |
| SOC investigations | [Phishing to DNS exfiltration](SOC-Investigations/Phishing-Unfolding/) | 35-alert Splunk queue triaged at 100% accuracy; full kill chain rebuilt from Sysmon; DNS-tunnelled exfiltration proved by decoding the queries |
| Detection engineering | [DNS tunnelling Sigma rules](Detection-Engineering/DNS-Tunnelling-Nslookup/) | Attacker behaviour from the SOC investigation turned into portable Sigma rules (single event + burst correlation), converted to Splunk and tested against 31 labelled events, with documented blind spots |
| Web security | [Broken access control: five labs, one root cause](Web-Security/PortSwigger-Access-Control/) | PortSwigger access control labs 5/5: vertical and horizontal privilege escalation via `robots.txt`, client-side JS, a forgeable cookie and leaked GUIDs, each mapped to OWASP/CWE with remediation and real-target method |
| Quantum security | [Post-quantum cryptographic inventory](Quantum-Cybersecurity/Crypto-Inventory/) | Every algorithm on a Linux workstation classified against the quantum threat; hybrid ML-KEM proved live; migration plan mapped to NIST IR 8547 |
| Quantum security | [ML-KEM demo](Quantum-Cybersecurity/ML-KEM-Demo/) | NIST's post-quantum key exchange (FIPS 203) run by hand with OpenSSL 3.5: encaps/decaps, an implicit-rejection tamper test, sizes and speed, and how the lattice maths works |

All environments are labs or my own machines. Identifiers are redacted, and no real organisation's data is included.
