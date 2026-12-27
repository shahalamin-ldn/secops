import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import az_samples  # noqa: E402
import azcheck  # noqa: E402
import webui  # noqa: E402

SAMPLE = az_samples.sample()
R = azcheck.check(SAMPLE)


def checks(result=R):
    return {(f["check"], f["resource"]) for f in result["findings"]}


def one(resource):
    return json.dumps({"resources": [resource]})


class FindsTheOpenDoors(unittest.TestCase):
    def test_rdp_open_to_the_internet(self):
        self.assertIn(("nsg-open-management", "nsg-runtime"), checks())

    def test_database_port_open_to_the_internet(self):
        self.assertIn(("nsg-open-database", "nsg-jump"), checks())

    def test_public_storage_with_a_public_container_is_critical(self):
        f = next(f for f in R["findings"] if f["check"] == "storage-public-blobs")
        self.assertEqual((f["resource"], f["severity"]), ("stcontosobackups", "critical"))

    def test_sql_open_to_everyone(self):
        self.assertIn(("sql-allow-all", "sql-contoso-rpa"), checks())

    def test_ai_keys_usable_from_anywhere(self):
        self.assertIn(("ai-keys-from-anywhere", "aoai-contoso-assistant"), checks())

    def test_admin_problems(self):
        self.assertIn(("admin-no-mfa", "it.ops@contoso.example"), checks())
        self.assertIn(("guest-admin", "consultant_partner.example#EXT#@contoso.example"), checks())
        self.assertIn(("stale-admin", "old.admin@contoso.example"), checks())


class LeavesGoodSettingsAlone(unittest.TestCase):
    def test_office_only_ssh_and_public_https_are_fine(self):
        titles = " ".join(f["title"] for f in R["findings"])
        self.assertNotIn("allow-ssh-office", titles)
        self.assertNotIn("allow-https", titles)
        self.assertNotIn("allow-vnet", titles)

    def test_locked_down_resources_are_not_flagged(self):
        flagged = {f["resource"] for f in R["findings"]}
        for name in ("stcontosorpalogs", "disk-runtime-02-data", "vm-runtime-02", "priya.shah@contoso.example", "admin@contoso.example"):
            self.assertNotIn(name, flagged)


class AttackPaths(unittest.TestCase):
    def test_public_vm_behind_open_rdp_is_a_path(self):
        titles = [p["title"] for p in R["paths"]]
        self.assertIn("The internet can try passwords on vm-runtime-01 right now", titles)

    def test_same_firewall_without_a_public_ip_is_not_a_path(self):
        self.assertFalse(any("vm-runtime-02" in p["title"] for p in R["paths"]))

    def test_score(self):
        self.assertEqual((R["grade"], R["exposure"]), ("F", 100))


class Fixes(unittest.TestCase):
    def test_applying_every_fix_closes_everything(self):
        fixed = azcheck.check(azcheck.apply_fixes(SAMPLE))
        self.assertEqual((fixed["findings"], fixed["paths"], fixed["grade"]), ([], [], "A"))

    def test_every_finding_has_a_fix_and_a_command(self):
        for f in R["findings"]:
            self.assertTrue(f["fix"] and f["command"] and f["why"], f["check"])
            self.assertTrue(all(a in azcheck.ATTACK for a in f["attack"]), f["check"])

    def test_commands_name_the_real_resource(self):
        rdp = next(f for f in R["findings"] if f["check"] == "nsg-open-management")
        self.assertEqual(rdp["command"], "az network nsg rule delete -g rg-contoso-rpa --nsg-name nsg-runtime -n allow-rdp-anywhere")


class InputFormats(unittest.TestCase):
    def test_plain_list_of_resources(self):
        r = azcheck.check(json.dumps([{"type": "Microsoft.Web/sites", "name": "w", "properties": {"httpsOnly": False}}]))
        self.assertIn(("web-http", "w"), checks(r))

    def test_rule_exported_as_its_own_resource(self):
        r = azcheck.check(json.dumps({"resources": [{"type": "Microsoft.Network/networkSecurityGroups/securityRules", "name": "nsg1/ssh",
                                                     "properties": {"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "Internet", "destinationPortRange": "20-25"}}]}))
        self.assertIn(("nsg-open-management", "nsg1"), checks(r))

    def test_deny_rules_and_private_sources_are_ignored(self):
        rule = {"direction": "Inbound", "access": "Deny", "sourceAddressPrefix": "*", "destinationPortRange": "3389"}
        r = azcheck.check(one({"type": "Microsoft.Network/networkSecurityGroups", "name": "n", "properties": {"securityRules": [{"name": "x", "properties": rule}]}}))
        self.assertEqual(r["findings"], [])

    def test_bad_input(self):
        for text in ("not json", "{\"resources\": []}", "42"):
            with self.assertRaises(ValueError):
                azcheck.check(text)


class Web(unittest.TestCase):
    def test_api(self):
        self.assertEqual(webui.run_action("check", {"json": SAMPLE})[0], 200)
        self.assertEqual(webui.run_action("fix", {"json": SAMPLE})[0], 200)
        self.assertEqual(webui.run_action("sample", {})[0], 200)
        self.assertEqual(webui.run_action("check", {})[0], 400)
        self.assertEqual(webui.demo_text(), SAMPLE)


if __name__ == "__main__":
    unittest.main()
