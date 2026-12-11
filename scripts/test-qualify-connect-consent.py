import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("consent", Path(__file__).with_name("qualify-connect-consent.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def record(**patch):
    return {"object": "authorized_connect_application", "oauth_resource": m.RESOURCE,
            "granted_scopes": ["openid"], "application": {
                "id": "conn_app_fixture", "client_id": "client_fixture", "application_type": "oauth",
                "uses_pkce": True, "redirect_uris": [{"uri": "https://" + "a"*32 + ".chromiumapp.org/oauth/companion"}]
            }, **patch}

class Consent(unittest.TestCase):
    def test_read_only_and_cancel(self):
        calls = []
        def req(method, path):
            calls.append((method, path))
            return {"object": "list", "data": [record()], "list_metadata": {"after": None}}
        self.assertIn("no change", m.run(req, "user_A", "user_B", "client_fixture"))
        self.assertIn("Cancelled", m.run(req, "user_A", "user_B", "client_fixture", True))
        self.assertTrue(all(method == "GET" and "/user_B/" in path for method, path in calls))

    def test_revoke_exact_secondary_only(self):
        calls = []
        def req(method, path):
            calls.append((method, path))
            if method == "DELETE":
                self.assertEqual(path, "/user_management/users/user_B/authorized_applications/conn_app_fixture")
                return None
            return {"object": "list", "data": [] if any(x[0] == "DELETE" for x in calls) else [record()], "list_metadata": {"after": None}}
        self.assertIn("removed", m.run(req, "user_A", "user_B", "client_fixture", True, lambda: True))
        self.assertEqual([x[0] for x in calls], ["GET", "GET", "DELETE", "GET"])

    def test_ambiguity_and_scope_refused(self):
        for rows in ([], [record(), record()], [record(oauth_resource="https://wrong.test")],
                     [record(granted_scopes=["openid", "profile"])], [record(org_id="org_fixture")]):
            with self.assertRaises(m.Refused):
                m.select_companion(rows, "client_fixture")
        with self.assertRaises(m.Refused):
            m.run(lambda *_: self.fail("no request"), "user_A", "user_A", "client_fixture", True)

    def test_explicit_null_is_client_wide_only(self):
        null = record(oauth_resource=None)
        missing = record()
        del missing["oauth_resource"]
        for row in (null, missing):
            with self.assertRaises(m.Refused):
                m.select_companion([row], "client_fixture")
        self.assertEqual(m.select_companion([null], "client_fixture", True)[1], None)
        for row in (missing, record(oauth_resource="https://wrong.test"),
                    record(oauth_resource=None, granted_scopes=["openid", "profile"]),
                    record(oauth_resource=None, organization_id="org_fixture")):
            with self.assertRaises(m.Refused):
                m.select_companion([row], "client_fixture", True)
        calls = []
        def req(method, path):
            calls.append((method, path))
            return {"object": "list", "data": [null], "list_metadata": {"after": None}}
        self.assertIn("resource unreported", m.run(req, "user_A", "user_B", "client_fixture", allow_client_wide_null_resource=True))
        self.assertEqual([c[0] for c in calls], ["GET"])
        self.assertIn("Cancelled", m.run(req, "user_A", "user_B", "client_fixture", True, allow_client_wide_null_resource=True))
        self.assertTrue(all(c[0] == "GET" for c in calls))

    def test_null_selection_cannot_change_before_delete(self):
        results = iter([{"object":"list","data":[record(oauth_resource=None)],"list_metadata":{"after":None}},
                        {"object":"list","data":[record()],"list_metadata":{"after":None}}])
        def req(method, path):
            self.assertEqual(method, "GET")
            return next(results)
        with self.assertRaises(m.Refused):
            m.run(req, "user_A", "user_B", "client_fixture", True, lambda: True, allow_client_wide_null_resource=True)

    def test_paginated_and_changed_selection(self):
        results = iter([{"object":"list","data":[record()],"list_metadata":{"after":"cursor"}},
                        {"object":"list","data":[record()],"list_metadata":{"after":None}}])
        self.assertEqual(len(m.authorization_rows(lambda *_: next(results), "user_B")), 2)
        changed = record()
        changed["application"]["id"] = "conn_app_other"
        results = iter([{"object":"list","data":[record()],"list_metadata":{"after":None}},
                        {"object":"list","data":[changed],"list_metadata":{"after":None}}])
        def req(method, path):
            self.assertEqual(method, "GET")
            return next(results)
        with self.assertRaises(m.Refused):
            m.run(req, "user_A", "user_B", "client_fixture", True, lambda: True)

if __name__ == "__main__":
    unittest.main()
