#!/usr/bin/env python3
"""Source pins for the Alma review obligations and the four shared behaviors."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def text(path):
    return (ROOT / path).read_text()


def cil_statements(prefix):
    return [
        line for line in text("packaging/rpm/aegis_client.cil").splitlines()
        if line.startswith(prefix)
    ]


def rust_strings(source, const_name):
    body = source.split("const %s: " % const_name, 1)[1]
    body = body.split("];", 1)[0]
    return re.findall(r'"(.*?)"', body)


class AlmaReviewObligations(unittest.TestCase):
    def test_review_lists_are_the_packaged_module(self):
        cil = text("packaging/rpm/aegis_client.cil")
        policy = text("tools/rpm-policy/src/client_policy/text.rs")
        self.assertIn('include_str!("../../../../packaging/rpm/aegis_client.cil")', policy)
        self.assertEqual(rust_strings(policy, "ALLOWS"), cil_statements("(allow "))
        self.assertEqual(rust_strings(policy, "NEVER"), cil_statements("(neverallow "))
        self.assertEqual(len(cil_statements("(allow ")), 53)
        self.assertNotIn("https_port_t", cil)
        self.assertNotIn("ipv6", cil)
        self.assertNotIn("nlmsg_read", cil.split("netlink_netfilter_socket", 1)[1])
        self.assertIn("const STATEMENT_LIMIT: usize = 96;", policy)
        self.assertIn("if line.starts_with(';')", policy)
        tests = text("tools/rpm-policy/src/client_policy/text_tests.rs")
        self.assertIn("fn unconfined_foreign_type_and_removed_neverallow_are_refused", tests)
        self.assertIn("fn permissive_audit_and_ipv6_lines_are_refused", tests)
        self.assertIn("fn an_extra_allow_or_transition_is_refused", tests)

    def test_every_permission_is_named_in_the_full_mode_document(self):
        doc = text("docs/operations/almalinux-full-mode-20261123.md")
        for line in cil_statements("(allow ") + cil_statements("(neverallow "):
            self.assertIn("`%s`" % line, doc)
        for phrase in (
            "умирает на EXEC",
            "умирает на NAMESPACE",
            "https_port_t",
            "nlmsg_read",
            "full_mode_acceptance",
            "restorecon",
            "chcon -h",
            "script_purge_rc=1",
            "AEGIS removal refused: the device guard is armed",
            "aegis-device-guard-block",
            "Incomplete first device arm left no sealed residue",
            "var/lib/nfs/statd",
            "var/lib/rpcbind",
            "owner",
            "semodule -X 400 -i",
            "guest-full-cycle.sh clean",
        ):
            self.assertIn(phrase, doc)

    def test_removal_restores_labels_and_refuses_a_symlink(self):
        host = text("tools/rpm-policy/src/client_policy/host.rs")
        self.assertIn("require_loaded(false)?;\n            restore_removed_labels()", host)
        self.assertIn("(Action::Remove, Verdict::Absent) => restore_removed_labels()", host)
        self.assertIn("(Action::Remove, Verdict::Keep) => Ok(())", host)
        self.assertIn("ErrorKind::NotFound => continue", host)
        self.assertIn('command.arg("-F")', host)
        self.assertIn('command.arg("-R")', host)
        self.assertIn("relabel_policy_paths(Verdict::Install)?", host)
        self.assertIn("relabel_policy_paths(Verdict::Keep)?", host)
        self.assertIn("relabel_policy_paths(Verdict::Remove)", host)
        self.assertIn("relabel(path, *directory)", host)
        self.assertIn("relabel(path, false)", host)
        self.assertIn("/var/log/aegis-client", host)

    def test_guard_chcon_does_not_follow_a_symlink(self):
        guard = text("scripts/aegis-device-egress-guard.sh")
        self.assertEqual(guard.count("chcon -h -t etc_t"), 2)
        self.assertNotIn("chcon -t etc_t", guard)
        self.assertIn('[[ ! -L "$dir" && ! -L "$batch" && ! -L "$base_file" ]]', guard)
        self.assertIn("[[ ! -L /var/lib/aegis-removal-barrier ]]", guard)
        self.assertEqual(guard.count("/usr/local/bin/aegis-client profile removal-barrier arm"), 1)
        self.assertNotIn("rpm_client_package_absent", guard)

    def test_purge_of_an_rpm_recovers_before_the_erase_and_a_bare_erase_refuses(self):
        uninstall = text("scripts/lib/aegis-ubuntu-manual-purge.sh")
        body = uninstall.split("purge_via_rpm() {", 1)[1].split("\n}", 1)[0]
        order = ["package_boot_policy_end", "teardown_wide_before_purge",
                 "stop_client_before_log_cleanup",
                 "/usr/bin/dnf -y --setopt=clean_requirements_on_remove=False remove frivane-client",
                 "residue_rpm_client_absent || return 1",
                 "RPM_ERASED=1", "purge_manual"]
        at = [body.index(step) for step in order]
        self.assertEqual(at, sorted(at))
        self.assertEqual(uninstall.count('[[ "${RPM_ERASED:-0}" == 1 ]] || teardown_wide_before_purge'), 1)
        detect = uninstall.split("detect_install_method() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(detect.index('echo "apt"'), detect.index('echo "rpm"'))
        self.assertLess(detect.index('echo "rpm"'), detect.index('echo "bootstrap"'))
        preun = text("scripts/build-rpm-packages.sh").split("CLIENT_PREUN=", 1)[1].split("CLIENT_POSTUN=", 1)[0]
        self.assertLess(preun.index('aegis_alma_guarded "$1" || exit $?'), preun.index("aegis_alma_carrier preun"))
        self.assertLess(preun.index("aegis_alma_guarded"), preun.index("disable --now"))
        guarded = text("packaging/rpm/client-carrier-scriptlet.sh").split("aegis_alma_armed() {", 1)[1]
        self.assertIn('[ "$1" -eq 0 ] && aegis_alma_armed || return 0', guarded)
        self.assertIn("table inet aegis_device_guard", guarded)

    def test_a_bare_erase_is_refused_only_while_the_guard_is_armed(self):
        source = text("packaging/rpm/client-carrier-scriptlet.sh")
        function = source[source.index("aegis_alma_armed() {"):]
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw) / "device-guard.conf"
            nft = Path(raw) / "nft"
            # Only grep: the host's own nft must not answer for the fixture.
            tools = str(Path(raw) / "tools")
            Path(tools).mkdir()
            (Path(tools) / "grep").symlink_to(shutil.which("grep"))
            body = function.replace("/var/lib/aegis-install/client/device-guard.conf", str(state))

            def erase(record, tables, count=0, status=0):
                state.unlink(missing_ok=True)
                if record is not None:
                    state.write_text(record)
                nft.unlink(missing_ok=True)
                if status is not None:
                    nft.write_text("#!/bin/sh\necho '%s'\nexit %d\n" % (tables, status))
                    nft.chmod(0o755)
                return subprocess.run(
                    ["/bin/sh", "-c", body + "\naegis_alma_guarded %d" % count],
                    env={"PATH": raw + ":" + tools}, capture_output=True, text=True)

            guard = "table inet aegis_device_guard"
            for record, tables in (("schema=2\narmed=1\n", ""), ("", ""), ("armed=0\n", guard), (None, guard)):
                refused = erase(record, tables)
                self.assertEqual(refused.returncode, 78, (record, tables))
                self.assertIn("aegis-ubuntu-uninstall.sh purge", refused.stderr)
            for record, tables in ((None, ""), ("armed=0\n", ""), ("armed=0\n", "table inet aegis_removal_barrier")):
                self.assertEqual(erase(record, tables).returncode, 0, (record, tables))
            self.assertEqual(erase("armed=1\n", guard, 1).returncode, 0)
            # A failing nft is not an absent table; a missing nft is, without a record.
            for record in (None, "armed=0\n"):
                self.assertEqual(erase(record, "", 0, 1).returncode, 78, record)
            self.assertEqual(erase(None, "", 0, None).returncode, 0)
            self.assertEqual(erase("armed=0\n", "", 0, None).returncode, 78)

    def test_an_upgrade_stops_the_guarded_client_and_starts_it_again(self):
        source = text("packaging/rpm/client-carrier-scriptlet.sh")
        build = text("scripts/build-rpm-packages.sh")
        pre = build.split("CLIENT_PRE=", 1)[1].split("CLIENT_POST=", 1)[0]
        post = build.split("CLIENT_POST=", 1)[1].split("CLIENT_PREUN=", 1)[0]
        # A refused generation replaces nothing, so it must not stop the client.
        self.assertLess(pre.index("aegis_alma_carrier pre"), pre.index("aegis_alma_pause"))
        self.assertLess(post.index("aegis_alma_policy install"), post.index("aegis_alma_resume"))
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            state, flag, calls = root / "guard.conf", root / "restart", root / "calls"
            uptime = root / "uptime"
            uptime.write_text("120.91 9.0\n")
            guard = root / "guard.sh"
            guard.write_text("echo guard $1 >> %s\n" % calls)
            tools = root / "tools"
            tools.mkdir()
            for name in ("cut", "grep", "rm", "sed", "tr"):
                (tools / name).symlink_to(shutil.which(name))
            (tools / "sleep").write_text("#!/bin/sh\necho sleep >> %s\n" % calls)
            (tools / "stat").write_text("#!/bin/sh\necho 1:2\n")
            (tools / "nft").write_text('#!/bin/sh\necho "$TABLES"\nexit "${NFT:-0}"\n')
            (tools / "systemctl").write_text(
                '#!/bin/sh\necho "$*" >> %s\ncase "$1" in\n'
                'show) case "$*" in *SubState*) echo "${STATE-running}" | tr , "\\n" | '
                'sed -n "$(grep -c SubState %s)p" ;;\n*) echo "${SINCE-100000000}" ;; esac ;;\nstop) exit "${STOP:-0}" ;;\n'
                'start) exit "${START:-0}" ;;\nesac\n' % (calls, calls))
            for name in ("stat", "systemctl", "nft", "sleep"):
                (tools / name).chmod(0o755)
            for old, new in (("/var/lib/aegis-install/client/device-guard.conf", state),
                             ("/run/aegis-rpm-client-restart", flag), ("/proc/uptime", uptime), ("/run/systemd/system", tools),
                             ("/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh", guard)):
                source = source.replace(old, str(new))

            def call(name, count, **env):
                calls.write_text("")
                done = subprocess.run(["/bin/sh", "-c", "%s\n%s %d" % (source, name, count)],
                                      env=dict(PATH=str(tools), **env), capture_output=True, text=True)
                return done.returncode, calls.read_text().split("\n")[:-1]

            active = ["show -p SubState --value aegis-client.service"]
            self.assertEqual(call("aegis_alma_pause", 2), (0, []))
            state.write_text("schema=2\narmed=0\n")
            self.assertEqual(call("aegis_alma_pause", 2), (0, []))
            state.write_text("schema=2\narmed=1\n")
            self.assertEqual(call("aegis_alma_pause", 1), (0, []))
            # A client the operator stopped stays stopped.
            self.assertEqual(call("aegis_alma_pause", 2, STATE="dead"), (0, active))
            self.assertFalse(flag.exists())
            self.assertEqual(call("aegis_alma_resume", 2), (0, []))
            age = "show -p ActiveEnterTimestampMonotonic --value aegis-client.service"
            stop = ["stop aegis-client.service"]
            stopped = active + [age] + stop
            self.assertEqual(call("aegis_alma_pause", 2, STOP="1"), (78, stopped))
            self.assertFalse(flag.exists())
            self.assertEqual(call("aegis_alma_pause", 2, STATE="failed"), (0, active))
            self.assertFalse(flag.exists())
            # One that failed and waits for its restart, or that nobody can name, is stopped.
            for unit in ("auto-restart", "reload", ""):
                self.assertEqual(call("aegis_alma_pause", 2, STATE=unit), (0, active + stop), unit)
                self.assertTrue(flag.exists(), unit)
            # A start under way is not cut short: it is waited for, then stopped.
            starting = [active[0], "sleep"] * 2
            self.assertEqual(call("aegis_alma_pause", 2, STATE="start-pre,start-post,running"),
                             (0, starting + stopped))
            self.assertTrue(flag.exists())
            self.assertEqual(call("aegis_alma_pause", 2, STATE="start,start-post,failed"), (0, starting + active))
            self.assertFalse(flag.exists())
            # Neither is one that has only just started, nor one that never ends.
            for state_row, since in ((",".join(["start-post"] * 200), "0"),
                                     (",".join(["running"] * 200), "101000000")):
                code, seen = call("aegis_alma_pause", 2, STATE=state_row, SINCE=since)
                self.assertEqual((code, seen.count("sleep"), stop[0] in seen), (78, 150, False), since)
                self.assertFalse(flag.exists())
            for since in ("99000000", "", "x"):
                self.assertEqual(call("aegis_alma_pause", 2, SINCE=since), (0, stopped), since)
            uptime.write_text("")
            self.assertEqual(call("aegis_alma_pause", 2, SINCE="119000000"), (0, stopped))
            uptime.write_text("120.91 9.0\n")
            flag.unlink()
            # One being stopped is waited for and stays stopped.
            self.assertEqual(call("aegis_alma_pause", 2, STATE="stop-sigterm"), (0, active + stop))
            self.assertFalse(flag.exists())
            # Every state the removal refuses in: a monitor refuses the swap in all of them.
            for record, env in (("", {}), ("armed=0\n", {"TABLES": "table inet aegis_device_guard"}),
                                (None, {"TABLES": "table inet aegis_device_guard"}),
                                ("armed=0\n", {"NFT": "1"}), (None, {"NFT": "1"})):
                state.unlink(missing_ok=True)
                if record is not None:
                    state.write_text(record)
                self.assertEqual(call("aegis_alma_pause", 2, **env), (0, stopped), (record, env))
                # Without a guard record there is no drop-in to refresh.
                refresh = ["guard refresh-client-dropin"] if record is not None else []
                self.assertEqual(call("aegis_alma_resume", 2), (0, refresh + ["start aegis-client.service"]))
            state.write_text("schema=2\narmed=1\n")
            # A flag left by an interrupted upgrade does not start a client stopped since.
            flag.write_text("")
            self.assertEqual(call("aegis_alma_pause", 2, STATE="dead"), (0, active))
            self.assertFalse(flag.exists())
            self.assertEqual(call("aegis_alma_resume", 2), (0, []))
            victim = root / "victim"
            victim.write_text("kept")
            flag.symlink_to(victim)
            self.assertEqual(call("aegis_alma_resume", 2), (0, []))
            self.assertEqual(call("aegis_alma_pause", 2), (0, stopped))
            self.assertEqual((victim.read_text(), flag.is_symlink()), ("kept", False))
            self.assertEqual(call("aegis_alma_resume", 1), (0, []))
            self.assertTrue(flag.exists())
            started = ["guard refresh-client-dropin", "start aegis-client.service"]
            self.assertEqual(call("aegis_alma_resume", 2), (0, started))
            self.assertFalse(flag.exists())
            flag.write_text("")
            self.assertEqual(call("aegis_alma_resume", 2, START="1"), (1, started))

    def test_an_erase_cut_after_its_helper_goes_on_without_it(self):
        source = text("packaging/rpm/client-carrier-scriptlet.sh").replace("%{_arch}", "x86_64")
        with tempfile.TemporaryDirectory() as raw:
            helper, manifest = Path(raw) / "alma-carrier", Path(raw) / "manifest.json"
            source = source.replace("/usr/lib/aegis/alma-carrier", str(helper))
            source = source.replace("/var/lib/aegis-install/alma-carrier/manifest.json", str(manifest))
            tools = Path(raw) / "tools"
            tools.mkdir()
            (tools / "grep").symlink_to(shutil.which("grep"))
            (tools / "stat").write_text('#!/bin/sh\ncase "$2" in %a) echo "$MODE" ;; %s) echo "$SIZE" ;; *) echo "$OWNER" ;; esac\n')
            (tools / "stat").chmod(0o755)

            def record(phase, intent="erase"):
                return ('{"schema":1,"generation":4,"phase":"%s","intent":"%s","count":0,"name":"aegis-client",'
                        '"epoch":0,"version":"0.3.50","release":"1","arch":"x86_64","deny_generation":null,'
                        '"services_enabled":false,"lease_at":"pre","helper_sha256":"%s"}' % (phase, intent, "a" * 64))

            def call(line, owner="0:0:1", mode="600", size="330"):
                return subprocess.run(["/bin/sh", "-c", source + "\n" + line],
                                      env={"PATH": str(tools), "OWNER": owner, "MODE": mode, "SIZE": size},
                                      capture_output=True, text=True).returncode

            steps = ("aegis_alma_carrier pre 2", "aegis_alma_carrier preun 0", "aegis_alma_policy remove 0")
            for phase, status in ((None, 78), ("sealed", 78), ("pre", 78), ("erasing", 0)):
                if phase:
                    manifest.write_text(record(phase))
                for line in steps:
                    self.assertEqual(call(line), status, (phase, line))
                # Without the files there is nothing to seal.
                for line in ("aegis_alma_carrier post 2", "aegis_alma_policy install 2"):
                    self.assertEqual(call(line), 78, (phase, line))
            # The record is believed only as the helper would believe it.
            for attributes in (("1000:0:1",), ("0:1000:1",), ("0:0:2",), ("0:0:1", "620"), ("0:0:1", "602"),
                               ("0:0:1", "600", "65537"), ("", "", "")):
                for line in steps:
                    self.assertEqual(call(line, *attributes), 78, (attributes, line))
            good = record("erasing")
            for bad in ('{"phase":"erasing"}', "x" + good, good + "x", good + "\n" + good, "\n" + good,
                        record("erasing", "install"), good.replace("aegis-client", "other"), ""):
                manifest.write_text(bad)
                for line in steps:
                    self.assertEqual(call(line), 78, (bad, line))
            manifest.write_text(good + "\n")
            self.assertEqual(call(steps[0]), 0)
            helper.symlink_to("/nonexistent")
            for line in steps:
                self.assertEqual(call(line), 78, line)

    def test_a_downgrade_to_a_package_with_an_older_helper_ends_with_one_version(self):
        # r5 and r6 helpers: no count above 2, and no policy remove of the package
        # the ledger no longer names, so the %preun of this package must not ask.
        source = text("packaging/rpm/client-carrier-scriptlet.sh").replace("%{_arch}", "x86_64")
        build = text("scripts/build-rpm-packages.sh")
        with tempfile.TemporaryDirectory() as raw:
            helper, calls = Path(raw) / "alma-carrier", Path(raw) / "calls"
            source = source.replace("/usr/lib/aegis/alma-carrier", str(helper))
            helper.write_text('#!/bin/sh\necho "$*" >> %s\nexit 78\n' % calls)
            helper.chmod(0o755)

            def call(body, count):
                calls.write_text("")
                done = subprocess.run(["/bin/sh", "-c", source + body, "scriptlet", str(count)],
                                      capture_output=True, text=True)
                return done.returncode, [line.split() for line in calls.read_text().splitlines()]

            preun = build.split("CLIENT_PREUN=", 1)[1].split("'\n", 1)[1].split("\n'", 1)[0]
            postun = 'aegis_alma_carrier postun "$1" || exit $?\n'
            self.assertIn(postun, build.split("CLIENT_POSTUN=", 1)[1])
            for count in (1, 2, 3):
                self.assertEqual(call("\n" + preun, count), (0, []), count)
                self.assertEqual(call("\n" + postun, count), (0, []), count)
            # Two versions left behind make %pre of the next package count 3.
            for body in ("aegis_alma_carrier pre", "aegis_alma_carrier post", "aegis_alma_policy install"):
                for count, passed in ((1, "1"), (2, "2"), (3, "2"), (4, "2")):
                    status, seen = call('\n%s "$1"\n' % body, count)
                    self.assertEqual(status, 78)
                    self.assertEqual(seen[0][seen[0].index("--count") + 1], passed)
            for body in ('aegis_alma_carrier preun "$1"', 'aegis_alma_policy remove "$1"'):
                status, seen = call("\n%s\n" % body, 0)
                self.assertEqual((status, seen[0][seen[0].index("--count") + 1]), (78, "0"))

    def test_four_shared_behaviors_stay_visible_in_source(self):
        install = text("install.sh")
        admitted = install.split("device_guard_admitted_action() {", 1)[1].split("\n}", 1)[0]
        self.assertIn("aegis-device-guard-block", admitted)
        self.assertIn("--service-type=oneshot", admitted)
        self.assertIn("/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh", admitted)
        self.assertIn('"$helper" "$action"', admitted)
        role = install.split("install_device_full_wide_role() {", 1)[1]
        self.assertIn(
            "Incomplete first device arm left no sealed residue and no armed guard; continuing enrollment.",
            role,
        )
        self.assertIn("residue_status\" == absent", role)
        dracut = install.split("95nfs creates these empty directories", 1)[1].split("source_map=", 1)[0]
        self.assertIn("var/lib/nfs/statd", dracut)
        self.assertIn("var/lib/nfs/statd/sm", dracut)
        self.assertIn("var/lib/rpcbind", dracut)
        self.assertIn("0o40700", dracut)
        self.assertIn("0o40755", dracut)
        self.assertIn("0o40770", dracut)
        self.assertIn("'nfs'", dracut)
        self.assertIn("'/dev/nfs'", dracut)
        self.assertIn("'/dev/iscsi'", dracut)
        self.assertIn("nfsroot=", dracut)
        allowed = dracut.split("allowed={", 1)[1].split("}", 1)[0]
        self.assertNotIn("'ip'", allowed)
        foreign = text("scripts/lib/aegis_auto_foreign_policy.py")
        self.assertIn("firewalld on nft 1.0.9", foreign)

    def test_only_firewalld_may_keep_empty_nat_hooks_and_owner_flags(self):
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        import aegis_auto_foreign_policy as policy

        def rules(table, hook="prerouting", base="accept", flags=None, rule=None):
            declared = {"family": "inet", "name": table}
            if flags:
                declared["flags"] = flags
            items = [{"metainfo": {"version": "1.0.9", "release_name": "x",
                                   "json_schema_version": 1}},
                     {"table": declared},
                     {"chain": {"family": "inet", "table": table, "name": "nat_x",
                                "type": "nat", "hook": hook, "prio": -100,
                                "policy": base}}]
            if rule:
                items.append({"rule": {"family": "inet", "table": table, "chain": "nat_x",
                                       "handle": 9, "expr": rule}})
            return {"nftables": items}

        def assess(*args, **kwargs):
            return policy.assess_rules(rules(*args, **kwargs), {"ip": b"", "ip6": b""},
                                       [b"", b""])

        assess("firewalld", flags=["owner", "persist"])
        for args, kwargs in ((("lab",), {}), (("nat",), {}), (("firewalld2",), {}),
                             (("firewalld",), {"hook": "input"}),
                             (("firewalld",), {"base": "drop"})):
            with self.subTest(args=args, kwargs=kwargs), self.assertRaisesRegex(
                    policy.ForeignPolicyRefused, "non-filter foreign chain"):
                assess(*args, **kwargs)
        for table, flags in (("lab", ["owner", "persist"]), ("firewalld", ["dormant"])):
            with self.subTest(table=table), self.assertRaisesRegex(
                    policy.ForeignPolicyRefused, "unreviewed nft table flags"):
                assess(table, flags=flags)
        with self.assertRaises(policy.ForeignPolicyRefused):
            assess("firewalld", rule=[{"redirect": {"port": 8443}}])

    def test_bundle_token_issuer_loads_from_the_public_library(self):
        install = text("install.sh")
        stub = install.split("auto_issue_first_bundle_token() {", 1)[1].split("\n}", 1)[0]
        self.assertIn('. "$ROOT/scripts/lib/root-state.sh"', stub)
        self.assertNotIn("python", stub.lower())
        library = text("scripts/lib/root-state.sh")
        self.assertIn("auto_issue_first_bundle_token() {", library)
        self.assertIn("bundle-token issue", library)
        self.assertIn("auto_v2_first_arm() (", install)
        self.assertNotIn("auto_v2_first_arm", library)
        self.assertNotIn("auto_v2_first_arm", text("scripts/aegis-origin-guard.sh"))


if __name__ == "__main__":
    unittest.main()
