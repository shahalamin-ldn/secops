"""Azure misconfiguration checker.

A building inspector for an Azure setup. It reads an export of your resources (an ARM template
from "Export template" in the portal or `az group export`, or Azure Resource Graph results) and
points at the open doors: remote access open to the whole internet, public storage, databases
anyone can reach, weak encryption settings, AI service keys usable from anywhere, and admin
accounts without MFA. It reads a file; it never connects to Azure.

Then it joins findings into attack paths ("this VM has a public address AND its firewall lets
the internet try passwords on it"), scores the setup, and gives each finding a fix with the
Azure CLI command that applies it.

Why it matters now: attackers run AI agents that scan the whole internet for open remote-desktop
and database ports within minutes of them appearing, and steal cloud AI keys to run models on
someone else's bill ("LLMjacking").
"""
from __future__ import annotations

import copy
import json
from datetime import datetime

import az_samples

INTERNET = {"*", "internet", "0.0.0.0/0", "any", "::/0"}
MGMT_PORTS = {22: "SSH", 3389: "Remote Desktop (RDP)", 5985: "WinRM", 5986: "WinRM over HTTPS", 23: "Telnet"}
DB_PORTS = {1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis"}
PRIVILEGED_ROLES = {"global administrator", "privileged role administrator", "owner", "user access administrator",
                    "security administrator", "application administrator"}
SEVERITY = ("low", "medium", "high", "critical")
WEIGHT = {"low": 2, "medium": 6, "high": 12, "critical": 25}

ATTACK = {"T1133": "External Remote Services", "T1110": "Brute Force", "T1190": "Exploit Public-Facing Application",
          "T1530": "Data from Cloud Storage", "T1078.004": "Valid Accounts: Cloud Accounts", "T1485": "Data Destruction",
          "T1557": "Adversary-in-the-Middle", "T1496": "Resource Hijacking", "T1552": "Unsecured Credentials"}


# ---------------------------------------------------------------------------------------------
# Reading the export

def _short(type_: str) -> str:
    return type_.split("/", 1)[-1].lower() if type_ else ""


def _name_of(ref) -> str:
    """Last part of a resource ID or a resourceId('...', 'name') expression."""
    if isinstance(ref, dict):
        ref = ref.get("id", "")
    ref = str(ref or "")
    if "resourceId(" in ref:
        return ref.rstrip(")]").split(",")[-1].strip(" '\"")
    return ref.rstrip("/").split("/")[-1]


def load(text: str) -> dict:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"that isn't valid JSON (line {e.lineno}, column {e.colno}): {e.msg}") from None
    if isinstance(doc, list):
        doc = {"resources": doc}
    if not isinstance(doc, dict) or not isinstance(doc.get("resources", []), list):
        raise ValueError("expected an ARM template export (with a \"resources\" list) or a list of resources")
    resources = []
    for r in doc.get("resources", []):
        if not isinstance(r, dict) or "type" not in r:
            continue
        r = dict(r)
        full = str(r.get("name", ""))
        r["path"] = full  # e.g. "stbackups/default/nightly": a child resource names its parent first
        r["parent"] = r.get("parent") or (full.split("/")[0] if "/" in full else "")
        r["name"] = _name_of(full) if "resourceId(" in full else full.split("/")[-1]
        r.setdefault("properties", {})
        resources.append(r)
    users = [u for u in doc.get("users", []) if isinstance(u, dict)]
    if not resources and not users:
        raise ValueError("no resources found in the file")
    return {"resources": resources, "users": users}


def _ports(rng) -> set[int] | str:
    """'3389' -> {3389}; '20-25' -> {20..25}; '*' -> 'all'."""
    out: set[int] = set()
    for part in (rng if isinstance(rng, list) else [rng]):
        part = str(part or "").strip()
        if part in ("*", ""):
            return "all"
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                if int(b) - int(a) > 1000:
                    return "all"
                out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return out


def _nsg_rules(resources):
    """Every NSG rule, whether nested in the NSG or exported as its own resource."""
    rules = []
    for r in resources:
        t = r["type"].lower()
        if t == "microsoft.network/networksecuritygroups":
            for rule in r["properties"].get("securityRules", []) or []:
                rules.append((r["name"], rule.get("name", "?"), rule.get("properties", rule)))
        elif t == "microsoft.network/networksecuritygroups/securityrules":
            nsg = r.get("parent") or r.get("nsg", "?")
            rules.append((nsg, r["name"], r["properties"]))
    return rules


# ---------------------------------------------------------------------------------------------
# The checklist

def _f(check, severity, resource, rtype, title, why, fix, command, attack):
    return {"check": check, "severity": severity, "risk": severity, "resource": resource, "type": rtype,
            "title": title, "why": why, "fix": fix, "command": command, "attack": attack}


def check_nsgs(resources, rg):
    out = []
    for nsg, rule, p in _nsg_rules(resources):
        if str(p.get("direction", "")).lower() != "inbound" or str(p.get("access", "")).lower() != "allow":
            continue
        sources = [p.get("sourceAddressPrefix")] + list(p.get("sourceAddressPrefixes") or [])
        if not any(str(s or "").lower() in INTERNET for s in sources):
            continue
        ports = _ports(p.get("destinationPortRanges") or p.get("destinationPortRange"))
        cmd = f"az network nsg rule delete -g {rg} --nsg-name {nsg} -n {rule}"
        if ports == "all":
            out.append(_f("nsg-any-any", "critical", nsg, "Network security group", f"Rule '{rule}' lets the whole internet reach every port",
                          "This firewall rule says: anyone, anywhere, any door. Every service on the machines behind it is exposed.",
                          "Delete the rule; allow only the ports you need, from the addresses that need them.", cmd, ["T1190", "T1133"]))
            continue
        for port, label in {**MGMT_PORTS, **DB_PORTS}.items():
            if port in ports:
                mgmt = port in MGMT_PORTS
                out.append(_f("nsg-open-management" if mgmt else "nsg-open-database", "high", nsg, "Network security group",
                              f"Rule '{rule}' opens {label} (port {port}) to the whole internet",
                              (f"{label} is the remote-control door. Open to everyone, it gets password-guessing attempts within minutes: "
                               "attackers' scanners, increasingly AI agents, sweep the whole internet for it around the clock.") if mgmt else
                              f"Databases should never face the internet. Anyone can try logins or known flaws against {label}.",
                              "Delete the rule and reach the machine through Azure Bastion or just-in-time VM access (Defender for Cloud)." if mgmt else
                              "Delete the rule and reach the database through a private endpoint or a specific allowed address.", cmd,
                              ["T1133", "T1110"] if mgmt else ["T1190", "T1110"]))
    return out


def check_storage(resources, rg):
    out = []
    public_containers = {}
    for r in resources:
        if r["type"].lower() == "microsoft.storage/storageaccounts/blobservices/containers":
            level = str(r["properties"].get("publicAccess", "None"))
            if level.lower() in ("blob", "container"):
                public_containers.setdefault(r.get("parent", ""), []).append((r["name"], level))
    for r in resources:
        if r["type"].lower() != "microsoft.storage/storageaccounts":
            continue
        p, n = r["properties"], r["name"]
        base = f"az storage account update -g {rg} -n {n}"
        if p.get("allowBlobPublicAccess") is True:
            open_ones = public_containers.get(n, [])
            sev = "critical" if open_ones else "high"
            extra = f" Containers already public: {', '.join(c for c, _ in open_ones)}." if open_ones else ""
            out.append(_f("storage-public-blobs", sev, n, "Storage account", "Files in this storage account can be made public, with no login" + (" (and some are)" if open_ones else ""),
                          "Anyone with the link can download them; attackers guess names like 'backups' and 'exports'." + extra,
                          "Turn off public blob access for the whole account.", f"{base} --allow-blob-public-access false", ["T1530"]))
        if p.get("supportsHttpsTrafficOnly") is False:
            out.append(_f("storage-http", "medium", n, "Storage account", "Allows unencrypted HTTP connections",
                          "Data and keys can travel in plain text, readable by anyone on the network path.",
                          "Require HTTPS.", f"{base} --https-only true", ["T1557"]))
        if str(p.get("minimumTlsVersion", "TLS1_2")).upper() in ("TLS1_0", "TLS1_1"):
            out.append(_f("storage-old-tls", "medium", n, "Storage account", f"Accepts outdated encryption ({p['minimumTlsVersion']})",
                          "Old TLS versions have known weaknesses.", "Require TLS 1.2 or later.", f"{base} --min-tls-version TLS1_2", ["T1557"]))
        if str((p.get("networkAcls") or {}).get("defaultAction", "Allow")).lower() == "allow":
            out.append(_f("storage-open-network", "medium", n, "Storage account", "Reachable from any network",
                          "With no network rules, anyone who gets a key or token can use it from anywhere in the world.",
                          "Deny by default and allow only your networks (or use a private endpoint).", f"{base} --default-action Deny", ["T1530"]))
        if p.get("allowSharedKeyAccess", True) is not False:
            out.append(_f("storage-shared-key", "low", n, "Storage account", "Account keys (master passwords) still work",
                          "An account key unlocks everything in the account and never expires on its own. Leaked keys are a classic cloud breach.",
                          "Switch to Entra ID sign-in and turn off shared keys.", f"{base} --allow-shared-key-access false", ["T1552"]))
    return out


def _vm_public(resources):
    """Which VMs have a public IP, and which NSG sits on their network card."""
    nics = {r["name"]: r for r in resources if r["type"].lower() == "microsoft.network/networkinterfaces"}
    info = {}
    for r in resources:
        if r["type"].lower() != "microsoft.compute/virtualmachines":
            continue
        public, nsgs = False, set()
        for ref in (r["properties"].get("networkProfile") or {}).get("networkInterfaces", []) or []:
            nic = nics.get(_name_of(ref))
            if not nic:
                continue
            if nic["properties"].get("networkSecurityGroup"):
                nsgs.add(_name_of(nic["properties"]["networkSecurityGroup"]))
            for ipc in nic["properties"].get("ipConfigurations", []) or []:
                if (ipc.get("properties") or ipc).get("publicIPAddress"):
                    public = True
        info[r["name"]] = {"public": public, "nsgs": nsgs}
    return info


def check_vms(resources, rg):
    out = []
    pub = _vm_public(resources)
    for r in resources:
        t = r["type"].lower()
        p, n = r["properties"], r["name"]
        if t == "microsoft.compute/virtualmachines":
            if pub.get(n, {}).get("public"):
                out.append(_f("vm-public-ip", "medium", n, "Virtual machine", "Has its own public internet address",
                              "A public address makes the machine directly reachable; its firewall rules are then the only thing in the way.",
                              "Remove the public IP and reach the VM through Azure Bastion, a VPN or a load balancer.",
                              f"az network nic ip-config update -g {rg} --nic-name <nic> -n <ip-config> --remove publicIpAddress", ["T1133"]))
            linux = (p.get("osProfile") or {}).get("linuxConfiguration") or {}
            if linux and linux.get("disablePasswordAuthentication") is False:
                out.append(_f("vm-password-login", "medium", n, "Virtual machine", "Linux login by password is switched on",
                              "Passwords can be guessed; SSH keys practically can't.", "Use SSH keys only.",
                              f"az vm update -g {rg} -n {n} --set osProfile.linuxConfiguration.disablePasswordAuthentication=true", ["T1110"]))
            if not (p.get("securityProfile") or {}).get("encryptionAtHost"):
                out.append(_f("vm-no-host-encryption", "low", n, "Virtual machine", "Encryption at host is off",
                              "Disks are encrypted at rest by default, but temporary disks and caches aren't unless this is on.",
                              "Turn on encryption at host (the VM must be stopped first).",
                              f"az vm update -g {rg} -n {n} --set securityProfile.encryptionAtHost=true", ["T1530"]))
        elif t == "microsoft.compute/disks":
            if str(p.get("networkAccessPolicy", "AllowAll")).lower() == "allowall" and str(p.get("publicNetworkAccess", "Enabled")).lower() == "enabled":
                out.append(_f("disk-public-export", "medium", n, "Managed disk", "Disk can be exported over the internet",
                              "Anyone given an export link can download a full copy of the disk, data and all.",
                              "Block public export.", f"az disk update -g {rg} -n {n} --network-access-policy DenyAll --public-network-access Disabled", ["T1530"]))
    return out


def check_keyvaults(resources, rg):
    out = []
    for r in resources:
        if r["type"].lower() != "microsoft.keyvault/vaults":
            continue
        p, n = r["properties"], r["name"]
        if not p.get("enablePurgeProtection"):
            out.append(_f("kv-no-purge-protection", "medium", n, "Key Vault", "Deleted secrets can be wiped for good straight away",
                          "Without purge protection, an attacker (or ransomware) with access can permanently destroy your keys and certificates.",
                          "Turn on purge protection (it can't be turned off again, which is the point).",
                          f"az keyvault update -g {rg} -n {n} --enable-purge-protection true", ["T1485"]))
        if str(p.get("publicNetworkAccess", "Enabled")).lower() == "enabled" and str((p.get("networkAcls") or {}).get("defaultAction", "Allow")).lower() == "allow":
            out.append(_f("kv-open-network", "medium", n, "Key Vault", "The vault holding your secrets is reachable from anywhere",
                          "Stolen credentials can be used against it from any network.", "Restrict to your networks or a private endpoint.",
                          f"az keyvault update -g {rg} -n {n} --default-action Deny", ["T1552"]))
    return out


def check_sql(resources, rg):
    out = []
    rules = {}
    for r in resources:
        if r["type"].lower() == "microsoft.sql/servers/firewallrules":
            server = r.get("parent") or r.get("server", "")
            rules.setdefault(server, []).append(r)
    for r in resources:
        if r["type"].lower() != "microsoft.sql/servers":
            continue
        p, n = r["properties"], r["name"]
        for fw in rules.get(n, []) + [{"name": x.get("name"), "properties": x.get("properties", x)} for x in p.get("firewallRules", []) or []]:
            fp = fw["properties"]
            start, end = fp.get("startIpAddress"), fp.get("endIpAddress")
            if start == "0.0.0.0" and end == "255.255.255.255":
                out.append(_f("sql-allow-all", "critical", n, "SQL server", f"Firewall rule '{fw['name']}' lets every address on the internet connect",
                              "0.0.0.0 to 255.255.255.255 is the whole internet. Only the database password stands between it and your data.",
                              "Delete the rule; allow specific addresses or use a private endpoint.",
                              f"az sql server firewall-rule delete -g {rg} -s {n} -n {fw['name']}", ["T1190", "T1110"]))
            elif start == "0.0.0.0" and end == "0.0.0.0":
                out.append(_f("sql-allow-azure", "medium", n, "SQL server", "'Allow Azure services' is on",
                              "This lets any Azure customer's resources reach the server, not just yours.",
                              "Turn it off and use private endpoints or specific rules.",
                              f"az sql server firewall-rule delete -g {rg} -s {n} -n {fw['name']}", ["T1190"]))
        if str(p.get("minimalTlsVersion", "1.2")) in ("1.0", "1.1"):
            out.append(_f("sql-old-tls", "medium", n, "SQL server", f"Accepts outdated encryption (TLS {p['minimalTlsVersion']})",
                          "Old TLS versions have known weaknesses.", "Require TLS 1.2.", f"az sql server update -g {rg} -n {n} --minimal-tls-version 1.2", ["T1557"]))
    return out


def check_webapps(resources, rg):
    out = []
    for r in resources:
        if r["type"].lower() != "microsoft.web/sites":
            continue
        p, n = r["properties"], r["name"]
        cfg = p.get("siteConfig") or {}
        if p.get("httpsOnly") is False:
            out.append(_f("web-http", "medium", n, "Web app", "Serves pages over plain HTTP", "Logins and cookies can be read or changed in transit.",
                          "Redirect everything to HTTPS.", f"az webapp update -g {rg} -n {n} --https-only true", ["T1557"]))
        if str(cfg.get("minTlsVersion", "1.2")) in ("1.0", "1.1"):
            out.append(_f("web-old-tls", "medium", n, "Web app", f"Accepts outdated encryption (TLS {cfg['minTlsVersion']})", "Old TLS versions have known weaknesses.",
                          "Require TLS 1.2.", f"az webapp config set -g {rg} -n {n} --min-tls-version 1.2", ["T1557"]))
        if str(cfg.get("ftpsState", "Disabled")).lower() == "allallowed":
            out.append(_f("web-ftp", "medium", n, "Web app", "Plain FTP uploads are allowed", "FTP sends the deployment password in plain text.",
                          "Disable FTP (or allow FTPS only).", f"az webapp config set -g {rg} -n {n} --ftps-state Disabled", ["T1552"]))
        if cfg.get("remoteDebuggingEnabled"):
            out.append(_f("web-remote-debug", "high", n, "Web app", "Remote debugging is switched on", "A debugging back door left open on a live site.",
                          "Turn it off.", f"az webapp config set -g {rg} -n {n} --remote-debugging-enabled false", ["T1190"]))
    return out


def check_ai(resources, rg):
    """Azure OpenAI and other AI services: keys that work from anywhere invite 'LLMjacking'."""
    out = []
    for r in resources:
        if r["type"].lower() != "microsoft.cognitiveservices/accounts":
            continue
        p, n = r["properties"], r["name"]
        keys_on = p.get("disableLocalAuth") is not True
        public = str(p.get("publicNetworkAccess", "Enabled")).lower() == "enabled"
        if keys_on and public:
            out.append(_f("ai-keys-from-anywhere", "high", n, f"AI service ({r.get('kind', 'Cognitive Services')})",
                          "AI service API keys work from anywhere on the internet",
                          "A leaked key (in code, a chat, a laptop) lets an attacker run AI models on your bill, or read what your apps send. "
                          "Stealing cloud AI keys to resell model access is common enough to have a name: LLMjacking.",
                          "Turn off key sign-in (use Entra ID identities) and restrict network access.",
                          f"az resource update -g {rg} -n {n} --resource-type Microsoft.CognitiveServices/accounts --set properties.disableLocalAuth=true",
                          ["T1496", "T1552"]))
    return out


def check_users(users, today):
    out = []
    for u in users:
        roles = [str(x) for x in u.get("roles", [])]
        priv = [x for x in roles if x.lower() in PRIVILEGED_ROLES]
        if not priv:
            continue
        name = u.get("userPrincipalName", "?")
        if u.get("mfaRegistered") is False:
            out.append(_f("admin-no-mfa", "critical", name, "Entra ID user", f"Admin account without MFA ({', '.join(priv)})",
                          "One phished or guessed password gives an attacker the keys to the whole tenant.",
                          "Require MFA for every admin with a Conditional Access policy, ideally phishing-resistant (passkeys or security keys).",
                          "Entra admin centre > Protection > Conditional Access > 'Require MFA for administrators'", ["T1078.004"]))
        if str(u.get("userType", "")).lower() == "guest":
            out.append(_f("guest-admin", "high", name, "Entra ID user", f"Guest account holds an admin role ({', '.join(priv)})",
                          "Guests are managed by another organisation: you can't see how well their account is protected.",
                          "Remove the role, or give it to a member account with MFA.", "Entra admin centre > Roles and administrators", ["T1078.004"]))
        last = u.get("lastSignIn")
        if last:
            try:
                days = (today - datetime.strptime(last[:10], "%Y-%m-%d")).days
            except ValueError:
                days = 0
            if days > 90:
                out.append(_f("stale-admin", "medium", name, "Entra ID user", f"Admin account unused for {days} days",
                              "Forgotten admin accounts are rarely watched, which makes them ideal to take over quietly.",
                              "Remove the role or disable the account.", "Entra admin centre > Users > Disable account", ["T1078.004"]))
    return out


# ---------------------------------------------------------------------------------------------
# Joining the dots

def attack_paths(resources, findings):
    paths = []
    pub = _vm_public(resources)
    open_mgmt = {}
    for f in findings:
        if f["check"] in ("nsg-open-management", "nsg-any-any"):
            open_mgmt.setdefault(f["resource"], []).append(f)
    for vm, info in pub.items():
        if not info["public"]:
            continue
        for nsg in info["nsgs"]:
            if nsg in open_mgmt:
                what = open_mgmt[nsg][0]["title"].split(" opens ")[-1].replace(" to the whole internet", "") if " opens " in open_mgmt[nsg][0]["title"] else "every port"
                paths.append({"severity": "critical", "risk": "critical", "title": f"The internet can try passwords on {vm} right now",
                              "steps": [f"{vm} has a public internet address", f"its firewall ({nsg}) lets anyone reach {what}",
                                        "so attackers' scanners will find it and start guessing passwords within minutes"],
                              "fix": "Remove the public IP or the firewall rule; either one closes the path.", "resources": [vm, nsg]})
    for f in findings:
        if f["check"] == "storage-public-blobs" and f["severity"] == "critical":
            paths.append({"severity": "critical", "risk": "critical", "title": f"Files in {f['resource']} can be downloaded by anyone",
                          "steps": ["public blob access is allowed on the account", "and at least one container is already public",
                                    "so anyone who guesses the address can download its files, no login needed"],
                          "fix": "Turn off public blob access on the account.", "resources": [f["resource"]]})
        if f["check"] == "ai-keys-from-anywhere":
            paths.append({"severity": "high", "risk": "high", "title": f"A leaked key for {f['resource']} would work from anywhere",
                          "steps": ["the AI service accepts API keys", "and accepts them from any network",
                                    "so one key pasted in code or a chat is enough to run models on your bill"],
                          "fix": "Use Entra ID identities instead of keys, and limit networks.", "resources": [f["resource"]]})
    return paths


def check(text: str, today: str | None = None) -> dict:
    doc = load(text)
    resources, users = doc["resources"], doc["users"]
    rg = next((r.get("resourceGroup") for r in resources if r.get("resourceGroup")), "<resource-group>")
    now = datetime.strptime(today, "%Y-%m-%d") if today else datetime(2026, 12, 27)
    findings = (check_nsgs(resources, rg) + check_storage(resources, rg) + check_vms(resources, rg) + check_keyvaults(resources, rg)
                + check_sql(resources, rg) + check_webapps(resources, rg) + check_ai(resources, rg) + check_users(users, now))
    findings.sort(key=lambda f: (-SEVERITY.index(f["severity"]), f["resource"]))
    paths = attack_paths(resources, findings)
    raw = sum(WEIGHT[f["severity"]] for f in findings) + sum(WEIGHT[p["severity"]] for p in paths)
    exposure = min(100, raw)
    grade = "A" if exposure == 0 else "B" if exposure < 15 else "C" if exposure < 35 else "D" if exposure < 60 else "F"
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITY}
    checked = sorted({r["type"].split("/")[1] if "/" in r["type"] else r["type"] for r in resources})
    return {"resources": len(resources), "users": len(users), "types": checked, "findings": findings, "paths": paths,
            "counts": counts, "exposure": exposure, "grade": grade, "attack_names": ATTACK}


# ---------------------------------------------------------------------------------------------
# "What if I applied every fix?"

def apply_fixes(text: str) -> str:
    """Return the same export with every fix applied, to show the setup the fixes lead to."""
    doc = json.loads(text)
    doc = {"resources": doc} if isinstance(doc, list) else copy.deepcopy(doc)
    keep = []
    for r in doc.get("resources", []):
        t, p = str(r.get("type", "")).lower(), r.setdefault("properties", {})
        if t == "microsoft.network/networksecuritygroups":
            p["securityRules"] = [x for x in p.get("securityRules", []) if not _bad_rule(x.get("properties", x))]
        elif t == "microsoft.network/networksecuritygroups/securityrules" and _bad_rule(p):
            continue
        elif t == "microsoft.network/networkinterfaces":
            for ipc in p.get("ipConfigurations", []) or []:
                (ipc.get("properties") or ipc).pop("publicIPAddress", None)
        elif t == "microsoft.storage/storageaccounts":
            p.update({"allowBlobPublicAccess": False, "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2", "allowSharedKeyAccess": False})
            p.setdefault("networkAcls", {})["defaultAction"] = "Deny"
        elif t == "microsoft.storage/storageaccounts/blobservices/containers":
            p["publicAccess"] = "None"
        elif t == "microsoft.compute/virtualmachines":
            p.setdefault("securityProfile", {})["encryptionAtHost"] = True
            linux = (p.get("osProfile") or {}).get("linuxConfiguration")
            if linux is not None:
                linux["disablePasswordAuthentication"] = True
        elif t == "microsoft.compute/disks":
            p.update({"networkAccessPolicy": "DenyAll", "publicNetworkAccess": "Disabled"})
        elif t == "microsoft.keyvault/vaults":
            p["enablePurgeProtection"] = True
            p.setdefault("networkAcls", {})["defaultAction"] = "Deny"
        elif t == "microsoft.sql/servers":
            p["minimalTlsVersion"] = "1.2"
            p["firewallRules"] = [x for x in p.get("firewallRules", []) if (x.get("properties", x).get("startIpAddress"), x.get("properties", x).get("endIpAddress")) not in (("0.0.0.0", "255.255.255.255"), ("0.0.0.0", "0.0.0.0"))]
        elif t == "microsoft.sql/servers/firewallrules" and p.get("startIpAddress") == "0.0.0.0":
            continue
        elif t == "microsoft.web/sites":
            p["httpsOnly"] = True
            p.setdefault("siteConfig", {}).update({"minTlsVersion": "1.2", "ftpsState": "Disabled", "remoteDebuggingEnabled": False})
        elif t == "microsoft.cognitiveservices/accounts":
            p.update({"disableLocalAuth": True, "publicNetworkAccess": "Disabled"})
        keep.append(r)
    doc["resources"] = keep
    for u in doc.get("users", []):
        u["mfaRegistered"] = True
        if str(u.get("userType", "")).lower() == "guest" or (u.get("lastSignIn", "9999") < "2026-09-28"):
            u["roles"] = [x for x in u.get("roles", []) if x.lower() not in PRIVILEGED_ROLES]
    return json.dumps(doc, indent=2)


def _bad_rule(p) -> bool:
    if str(p.get("direction", "")).lower() != "inbound" or str(p.get("access", "")).lower() != "allow":
        return False
    sources = [p.get("sourceAddressPrefix")] + list(p.get("sourceAddressPrefixes") or [])
    if not any(str(s or "").lower() in INTERNET for s in sources):
        return False
    ports = _ports(p.get("destinationPortRanges") or p.get("destinationPortRange"))
    return ports == "all" or bool(set(ports) & (set(MGMT_PORTS) | set(DB_PORTS)))


# ---------------------------------------------------------------------------------------------

def _text(body):
    text = body.get("json")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("json is required: paste an Azure export")
    if len(text) > 3_000_000:
        raise ValueError("the export must be 3,000,000 characters or fewer")
    return text


def _api_check(body: dict) -> dict:
    return check(_text(body))


def _api_fix(body: dict) -> dict:
    fixed = apply_fixes(_text(body))
    return {"json": fixed, "result": check(fixed)}


def _api_sample(body: dict) -> dict:
    return {"json": az_samples.sample()}


API = {"check": _api_check, "fix": _api_fix, "sample": _api_sample}


def main(argv=None) -> int:
    import argparse
    p = argparse.ArgumentParser(description="Check an Azure export (ARM template or resource list) for misconfigurations.")
    p.add_argument("file", nargs="?", help="JSON export; leave out to use the built-in sample")
    p.add_argument("--fixed", action="store_true", help="show the result after applying every fix")
    a = p.parse_args(argv)
    if a.file:
        text = open(a.file, encoding="utf-8").read()
    else:
        text = az_samples.sample()
    if a.fixed:
        text = apply_fixes(text)
    r = check(text)
    print(f"Checked {r['resources']} resources and {r['users']} admin accounts. Exposure {r['exposure']}/100, grade {r['grade']}.")
    for path in r["paths"]:
        print(f"PATH [{path['severity'].upper()}] {path['title']}")
    for f in r["findings"]:
        print(f"  [{f['severity'].upper():8}] {f['resource']}: {f['title']}")
    return 1 if r["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
