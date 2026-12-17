# Honeypot software overview

Checked: 17 December 2026. Prices are list prices from the vendors' own or AWS Marketplace pages on that date, unless noted.

- **Free:** the open-source tools cover most protocols, but you run them yourself.
- **Paid, with public prices:** from about €75 per month (SecurityHive) to $54,000 per year (Acalvio).
- **Enterprise:** most vendors only give quotes.

## Open source (free)

"Activity" shows the latest release, or the last code push where a project is quiet.

| Tool | What it imitates | Notable features | Licence | Activity |
|---|---|---|---|---|
| [T-Pot](https://github.com/telekom-security/tpotce) | 20+ honeypots in one platform | Elastic dashboards, attack map, Suricata; needs 8–16 GB RAM and 128–256 GB disk | GPL-3.0 | Active; last release Dec 2024, code pushed Dec 2026 |
| [Cowrie](https://github.com/cowrie/cowrie) | SSH, Telnet | Fake shell or proxy to real VMs, session replay, captures uploaded files, experimental AI replies | See repo | Very active; release Dec 2026 |
| [OpenCanary](https://github.com/thinkst/opencanary) | Many network services, e.g. SSH, HTTP, RDP and databases | Very light (runs on a Raspberry Pi), alerts on contact | BSD-3-Clause | Active; release Sep 2026 |
| [Beelzebub](https://github.com/beelzebub-labs/beelzebub) | SSH, HTTP, TCP, Telnet, MCP | YAML setup, optional AI replies, bait tools for AI agents; paid platform with no public price | GPL-3.0 | Very active; release Dec 2026 |
| [Galah](https://github.com/0x4D31/galah) | HTTP(S) | AI answers any web request; you pay for the AI usage unless you host the model | Apache-2.0 | Quiet since Jul 2025 |
| [Conpot](https://github.com/mushorg/conpot) | Industrial control systems | Custom device templates | GPL-2.0 | Active; release Sep 2026 |
| [Dionaea](https://github.com/DinoTools/dionaea) | SMB, FTP, SQL, SIP and others | Detects shellcode | GPL-2.0 | Quiet since Aug 2024 |
| [SNARE](https://github.com/mushorg/snare) + [TANNER](https://github.com/mushorg/tanner) | Websites | Clones a site and emulates vulnerabilities | GPL-3.0 | SNARE quiet since Jun 2024 |

## Commercial, with public prices

| Product | Price | Main features |
|---|---|---|
| [Canarytokens](https://docs.canarytokens.org/) | Free | Tripwires such as fake AWS keys and Word files |
| [Thinkst Canary](https://canary.tools/) | $7,500/year for 5 | Hardware, virtual and cloud decoys, hosted console, unlimited tokens, support |
| [SecurityHive](https://securityhive.io/pricing) | €75 or €120 per honeypot/month excl. VAT; 25% off annually | Device templates and honeytokens; the higher tier adds VLANs and webhooks |
| [Tracebit](https://tracebit.com/pricing) | Free edition; from $999/month; Enterprise by quote | Cloud, credential and CI/CD canaries; Kubernetes and Okta in Enterprise |
| [OpenCanary on AWS](https://aws.amazon.com/marketplace/pp/prodview-6sdhuusdfxins) (third party) | $100/month plus AWS costs | Preconfigured OpenCanary server |
| [Acalvio ShadowPlex](https://aws.amazon.com/marketplace/pp/prodview-oblxl5npnsjne) | $54,000/year per 500 protected IPs | Agentless decoys for identity, cloud and industrial systems, automated containment |

Actual Thinkst contracts vary: [Vendr](https://www.vendr.com/marketplace/thinkst-canary) reports a median of $9,945 per year across 12 purchases.

## Enterprise, no public price found

- **[FortiDeceptor](https://www.fortinet.com/products/fortideceptor):** IT, OT and IoT decoys with automatic quarantine. Available as an appliance, VM or SaaS.
- **[Zscaler Deception](https://www.zscaler.com/products-and-solutions/deception-technology):** endpoint, Active Directory and cloud decoys, plus decoy chatbots and AI APIs. Built into Zscaler's platform.
- **[CounterCraft](https://www.countercraftsec.com/):** AI-generated "digital twin" environments and threat intelligence.
- **SentinelOne Hologram:** check before considering it. [PeerSpot](https://www.peerspot.com/products/attivo-networks-reviews) marks it end-of-life, but no vendor confirmation was found.
- **Microsoft Defender deception:** rule it out. Microsoft [announced its retirement](https://mc.merill.net/message/MC1137611), with decoys to be removed by 31 October 2025.

## Tools aimed at AI agents and crawlers

These are the closest to [Honeypotey's design](superpowers/specs/2026-12-17-honeypotey-design.md):

- **[Mantis](https://arxiv.org/abs/2410.20911):** traps AI attackers using prompt injection. Its authors report over 95% effectiveness. GitHub detects no licence, so don't reuse the code without checking.
- **[Nepenthes and Iocaine](https://dev.to/toxsec/deploy-an-ai-tar-pit-with-nepenthes-or-ai-labyrinth-3m8g):** endless mazes for AI crawlers rather than attackers.
- **Cloudflare AI Labyrinth:** a similar maze, available even on Cloudflare's free plan.

## What this means for Honeypotey

- **Possible gap:** no product was found that combines a consistent fake company, behaviour scoring and traps that drain an AI agent's resources. This wasn't an exhaustive search.
- **Closest to compare:** Beelzebub and Galah for web and AI bait, and Mantis for trapping agents.
- **Support for skipping AI answers:** Galah's own documentation warns that the honeypot can be recognised and that attackers can run up the AI bill.

## Which to choose

- **Internal alarm, no budget:** OpenCanary plus Canarytokens
- **Internal alarm, little upkeep:** Thinkst Canary, or SecurityHive for only one or two decoys
- **Attack research:** T-Pot, or Cowrie for SSH only
- **Cloud-heavy company:** Tracebit
- **Large enterprise:** quotes from Acalvio, Fortinet and Zscaler
