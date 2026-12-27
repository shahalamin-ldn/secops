"""A made-up Azure setup for the checker: Contoso's RPA platform, as an ARM template export.

It mixes real-world mistakes with things done right (an SSH rule limited to the office address,
a VM with no public IP, a properly locked-down storage account), so the checker has to tell
them apart. Every name and address is invented; IPs come from the ranges reserved for documentation.
"""
import json

SUB = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-contoso-rpa/providers"


def _id(kind, name):
    return {"id": f"{SUB}/{kind}/{name}"}


def _rule(name, port, source, priority, access="Allow"):
    return {"name": name, "properties": {"direction": "Inbound", "access": access, "protocol": "Tcp", "priority": priority,
                                         "sourceAddressPrefix": source, "destinationPortRange": port, "destinationAddressPrefix": "*"}}


def _nic(name, nsg, public_ip=None):
    ipc = {"name": "ipconfig1", "properties": {"privateIPAllocationMethod": "Dynamic", "subnet": _id("Microsoft.Network/virtualNetworks/subnets", "snet-runtime")}}
    if public_ip:
        ipc["properties"]["publicIPAddress"] = _id("Microsoft.Network/publicIPAddresses", public_ip)
    return {"type": "Microsoft.Network/networkInterfaces", "name": name, "resourceGroup": "rg-contoso-rpa", "location": "uksouth",
            "properties": {"ipConfigurations": [ipc], "networkSecurityGroup": _id("Microsoft.Network/networkSecurityGroups", nsg)}}


def _vm(name, nic, linux=False, host_encryption=False, password_login=False):
    os_profile = {"computerName": name, "adminUsername": "rpaadmin"}
    if linux:
        os_profile["linuxConfiguration"] = {"disablePasswordAuthentication": not password_login}
    else:
        os_profile["windowsConfiguration"] = {"enableAutomaticUpdates": True}
    return {"type": "Microsoft.Compute/virtualMachines", "name": name, "resourceGroup": "rg-contoso-rpa", "location": "uksouth",
            "properties": {"hardwareProfile": {"vmSize": "Standard_D4s_v5"}, "osProfile": os_profile,
                           "networkProfile": {"networkInterfaces": [_id("Microsoft.Network/networkInterfaces", nic)]},
                           "securityProfile": {"encryptionAtHost": host_encryption}}}


def build() -> dict:
    rg = {"resourceGroup": "rg-contoso-rpa", "location": "uksouth"}
    resources = [
        {"type": "Microsoft.Network/networkSecurityGroups", "name": "nsg-runtime", **rg, "properties": {"securityRules": [
            _rule("allow-rdp-anywhere", "3389", "*", 100),                 # the classic mistake
            _rule("allow-https", "443", "Internet", 110),                   # fine: a website is meant to be public
            _rule("allow-vnet", "*", "VirtualNetwork", 120)]}},             # fine: only inside the private network
        {"type": "Microsoft.Network/networkSecurityGroups", "name": "nsg-jump", **rg, "properties": {"securityRules": [
            _rule("allow-ssh-office", "22", "203.0.113.10/32", 100),        # fine: only from the office address
            _rule("allow-sql-temp", "1433", "Internet", 110)]}},            # "temporary", two years ago
        {"type": "Microsoft.Network/publicIPAddresses", "name": "pip-runtime-01", **rg, "properties": {"publicIPAllocationMethod": "Static"}},
        {"type": "Microsoft.Network/publicIPAddresses", "name": "pip-jump-01", **rg, "properties": {"publicIPAllocationMethod": "Static"}},
        _nic("nic-runtime-01", "nsg-runtime", public_ip="pip-runtime-01"),
        _nic("nic-runtime-02", "nsg-runtime"),                               # same firewall, but no public address
        _nic("nic-jump-01", "nsg-jump", public_ip="pip-jump-01"),
        _vm("vm-runtime-01", "nic-runtime-01"),
        _vm("vm-runtime-02", "nic-runtime-02", host_encryption=True),
        _vm("vm-jump-01", "nic-jump-01", linux=True, host_encryption=True, password_login=True),
        {"type": "Microsoft.Compute/disks", "name": "disk-runtime-01-data", **rg, "properties": {"diskSizeGB": 256, "networkAccessPolicy": "AllowAll", "publicNetworkAccess": "Enabled"}},
        {"type": "Microsoft.Compute/disks", "name": "disk-runtime-02-data", **rg, "properties": {"diskSizeGB": 256, "networkAccessPolicy": "DenyAll", "publicNetworkAccess": "Disabled"}},
        {"type": "Microsoft.Storage/storageAccounts", "name": "stcontosorpalogs", **rg, "kind": "StorageV2",
         "properties": {"allowBlobPublicAccess": False, "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2",
                        "allowSharedKeyAccess": False, "networkAcls": {"defaultAction": "Deny"}}},      # done right
        {"type": "Microsoft.Storage/storageAccounts", "name": "stcontosobackups", **rg, "kind": "StorageV2",
         "properties": {"allowBlobPublicAccess": True, "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_0",
                        "networkAcls": {"defaultAction": "Allow"}}},
        {"type": "Microsoft.Storage/storageAccounts/blobServices/containers", "name": "stcontosobackups/default/nightly-backups", **rg,
         "properties": {"publicAccess": "Container"}},
        {"type": "Microsoft.KeyVault/vaults", "name": "kv-contoso-rpa", **rg,
         "properties": {"sku": {"family": "A", "name": "standard"}, "enableSoftDelete": True, "enablePurgeProtection": False,
                        "publicNetworkAccess": "Enabled", "networkAcls": {"defaultAction": "Allow"}}},
        {"type": "Microsoft.Sql/servers", "name": "sql-contoso-rpa", **rg, "properties": {"administratorLogin": "sqladmin", "minimalTlsVersion": "1.2", "publicNetworkAccess": "Enabled"}},
        {"type": "Microsoft.Sql/servers/firewallRules", "name": "sql-contoso-rpa/AllowAllWindowsAzureIps", **rg,
         "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"}},
        {"type": "Microsoft.Sql/servers/firewallRules", "name": "sql-contoso-rpa/temp-allow-all", **rg,
         "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"}},
        {"type": "Microsoft.Web/sites", "name": "app-contoso-portal", **rg, "kind": "app",
         "properties": {"httpsOnly": False, "siteConfig": {"minTlsVersion": "1.0", "ftpsState": "AllAllowed", "remoteDebuggingEnabled": False}}},
        {"type": "Microsoft.CognitiveServices/accounts", "name": "aoai-contoso-assistant", **rg, "kind": "OpenAI",
         "properties": {"customSubDomainName": "aoai-contoso-assistant", "disableLocalAuth": False, "publicNetworkAccess": "Enabled"}},
    ]
    users = [
        {"userPrincipalName": "admin@contoso.example", "roles": ["Global Administrator"], "mfaRegistered": True, "userType": "Member", "lastSignIn": "2026-12-22"},
        {"userPrincipalName": "it.ops@contoso.example", "roles": ["Owner"], "mfaRegistered": False, "userType": "Member", "lastSignIn": "2026-12-24"},
        {"userPrincipalName": "consultant_partner.example#EXT#@contoso.example", "roles": ["Owner"], "mfaRegistered": True, "userType": "Guest", "lastSignIn": "2026-11-30"},
        {"userPrincipalName": "old.admin@contoso.example", "roles": ["Global Administrator"], "mfaRegistered": True, "userType": "Member", "lastSignIn": "2026-05-02"},
        {"userPrincipalName": "priya.shah@contoso.example", "roles": ["Reader"], "mfaRegistered": False, "userType": "Member", "lastSignIn": "2026-12-23"},
    ]
    return {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", "contentVersion": "1.0.0.0",
            "resources": resources, "users": users}


def sample() -> str:
    return json.dumps(build(), indent=2)
