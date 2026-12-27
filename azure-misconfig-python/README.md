# Azure misconfiguration checker

Project 35, stage **Cloud**. Python standard library only, web UI, 24 tests.

## In plain English

A building inspector for an Azure setup. It reads the building plans (an export of your Azure resources) and points at the open doors: the back door propped open to the street (remote desktop open to the whole internet), the filing cabinet left unlocked in the lobby (public storage), the manager's office with no key card (admins without MFA). It never breaks in: it only reads the file, and never connects to Azure.

Then it does what a good inspector does: joins the dots. "This machine has its own public address **and** its firewall lets anyone try passwords on it" is far worse than either fact alone. That's an **attack path**.

![Azure misconfiguration checker: attack paths and findings for the sample setup](docs/screenshot.png)

## What it checks

| Area | Checks |
|---|---|
| **Firewalls (NSGs)** | Remote access (RDP 3389, SSH 22, WinRM, Telnet) or database ports (SQL Server, MySQL, PostgreSQL, MongoDB, Redis) open to the internet; rules that open every port |
| **Virtual machines and disks** | Public IP addresses; Linux password login; encryption at host; disks exportable over the internet |
| **Storage** | Public blob access (critical if a container is already public); plain HTTP; old TLS; open to every network; account keys still enabled |
| **Key Vault** | No purge protection (secrets can be destroyed for good); open to every network |
| **SQL** | Firewall rule for the whole internet (0.0.0.0 to 255.255.255.255); "Allow Azure services"; old TLS |
| **Web apps** | Plain HTTP; old TLS; FTP; remote debugging left on |
| **AI services (Azure OpenAI)** | API keys that work from any network |
| **Admin accounts** (optional `users` list) | Admins without MFA; guest accounts with admin roles; admin accounts unused for 90+ days |

Every finding has a plain "why it matters", a fix, the Azure CLI command for it, and MITRE ATT&CK labels (e.g. T1133 External Remote Services, T1530 Data from Cloud Storage, T1078.004 Cloud Accounts, T1496 Resource Hijacking).

**Attack paths** it joins up:
- a VM with a public IP whose firewall opens remote access;
- a storage account that allows public access and already has a public container;
- an AI service whose keys work from anywhere.

**Apply every fix** shows the same export with all fixes applied and its new score, so you can see the end state before touching anything. It changes nothing in Azure.

## The sample

Contoso's made-up RPA platform: three VMs, two firewalls, storage, Key Vault, SQL, a web portal, an Azure OpenAI resource and five admin accounts. It mixes real mistakes with things done right, and the checker must leave the good ones alone:
- an SSH rule limited to the office address;
- a public HTTPS rule;
- a VM behind the same open firewall but with **no** public IP, so no path;
- a fully locked-down storage account.

Result: 3 attack paths, 22 findings, grade **F**. After applying every fix: no findings, grade **A**.

## How to run it

```
python azcheck.py                  # the built-in sample
python azcheck.py export.json      # your own export
python azcheck.py --fixed          # the sample with every fix applied
python webui.py                    # the web page, on this computer only
```

Get an export from the Azure portal (resource group → **Export template**) or `az group export -n <resource-group>`. To check admin accounts, add a `"users"` list, with `userPrincipalName`, `roles`, `mfaRegistered`, `userType` and `lastSignIn` for each admin, from Entra's authentication methods and sign-in reports.

## Why AI agents change this

- **The scan comes within minutes.** Attackers' scanners, increasingly run by AI agents, sweep the whole internet for open RDP, SSH and database ports around the clock. A "temporary" firewall rule gets found long before anyone remembers to remove it.
- **Cloud AI keys are a target.** Stealing API keys for cloud AI services to run models on someone else's bill, or resell the access, is common enough to have a name: **LLMjacking**. An Azure OpenAI resource that accepts keys from any network turns one leaked key into an open tab.
- **Attackers chain small mistakes.** An agent doesn't need one huge hole; it combines a public IP, an open port and a weak password. That's why the checker reports attack paths, not just a list.

## Limits

- **It's a snapshot of a file.** It can't see settings the export leaves out (for example policies applied at subscription level, Defender for Cloud plans, or a firewall in front of the network). Microsoft Defender for Cloud does this live and in far more depth; this tool shows the thinking behind it.
- **NSGs attached to subnets** aren't linked to VMs yet; only NSGs on network cards are used for attack paths.
- **MFA status comes from your `users` list**, not from Entra directly.
- Severities are judgement calls. Real teams tune them to their own risk.

## Security of the tool itself

Saves nothing and makes no network calls (checked by the toolbox's honest-labels test). The web UI listens on 127.0.0.1 only, checks the Host and Origin headers, accepts only JSON, caps request size, and sends a strict Content-Security-Policy. Everything on the page is inserted as text, never as HTML.
