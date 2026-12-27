# Study guide: Azure misconfiguration checker

## In one sentence

It reads the settings of an Azure setup and points at the doors left open, before an attacker's scanner finds them.

## The analogy

A building inspector with the building plans. The plans are an export of your Azure setup: a JSON file listing every resource and its settings. The inspector walks through them and points at the back door propped open, the filing cabinet left unlocked in the lobby, the manager's office with no key card. The inspector never breaks in, and this tool never connects to Azure.

## How it works

1. It reads the export and makes a list of every resource: firewalls, virtual machines, disks, storage, Key Vaults, databases, web apps, AI services, and (if you add them) admin accounts.
2. It runs a checklist against each one. For example: is Remote Desktop (port 3389) open to the whole internet? Can files in storage be downloaded with no login? Does an admin sign in without MFA?
3. It joins findings that only matter together into **attack paths**. A machine with a public address **and** an open Remote Desktop door is a way in. The same open door on a machine with no public address is not.
4. It gives every finding a plain fix and the Azure CLI command that does it.
5. It scores the setup from A to F, and **Apply every fix** shows the score after all the fixes.

## Words to know

- **Misconfiguration:** a setting left in an unsafe state. Most cloud breaches start with one, not with clever hacking.
- **NSG (network security group):** Azure's firewall. A list of rules saying which traffic may reach a machine.
- **Port:** a numbered door on a machine. 3389 is Remote Desktop, 22 is SSH, 1433 is SQL Server.
- **Public IP:** an address the whole internet can reach.
- **Attack path:** findings that join up into a route from the internet to something valuable.
- **ARM template:** the JSON description of Azure resources that the portal's "Export template" gives you.
- **Purge protection:** stops deleted secrets being wiped for good straight away, so ransomware can't destroy them.
- **LLMjacking:** stealing someone's cloud AI keys to run models on their bill, or sell the access.
- **MFA:** a second login step (an app prompt or code) on top of the password.

## The AI-agent angle

- Attackers' bots, more and more often AI agents, sweep the whole internet every few minutes looking for open Remote Desktop and database ports. A "temporary" rule is found long before anyone remembers to delete it.
- Agents are good at chaining small mistakes into a way in, which is why the tool reports paths and not just a list.
- AI keys are now a target in their own right (LLMjacking). An Azure OpenAI service whose keys work from any network turns one leaked key into an open bar tab.

## Its limits

- It only sees what's in the export file. Settings that live elsewhere (Entra ID policies, Defender, activity logs) are out of view unless you add them.
- It checks a fixed list of known mistakes. It won't spot a new kind of problem.
- Microsoft Defender for Cloud does this live, across a whole company, in far more depth. This tool shows the thinking behind it.

## Try it

1. Press **Inspect** and read the three attack paths first.
2. Find **vm-runtime-02** in the export. It sits behind the same open firewall as vm-runtime-01. Why does it have no attack path?
3. Press **Apply every fix** and watch the grade go from F to A.
4. Press **Reset to sample**, change `"publicNetworkAccess": "Enabled"` on the AI service to `"Disabled"`, and inspect again. What disappeared?

## Check yourself

Q: What is an attack path, in your own words?
A: Two or more findings that join up into a route in. Each one alone might be survivable; together they let an attacker reach something.

Q: vm-runtime-02 shares the open Remote Desktop firewall with vm-runtime-01. Why does only vm-runtime-01 have an attack path?
A: vm-runtime-02 has no public IP address, so the internet can't reach it to try the open door.

Q: Why is an AI service with keys that work from anywhere a problem?
A: Anyone who gets hold of a key can use the AI service on your bill from anywhere in the world. That's LLMjacking.

Q: Why does the tool leave the SSH rule limited to the office address alone?
A: Because it's done right: only one known address can reach it. A tool that flags good settings too gets ignored.
