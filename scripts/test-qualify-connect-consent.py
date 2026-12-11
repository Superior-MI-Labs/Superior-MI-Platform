import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("consent", Path(__file__).with_name("qualify-connect-consent.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def record(**patch):
    # Actual operator-observed field set: no resource or organization field.
    return {"object": "authorized_connect_application", "id": "authorized_connect_app_fixture",
            "granted_scopes": ["openid"], "application": {
                "id": "conn_app_fixture", "client_id": m.STAGING_CLIENT, "application_type": "oauth",
                "uses_pkce": True, "is_first_party": True, "redirect_uris": [{"uri": m.STAGING_CALLBACK}]
            }, **patch}

def response(rows, after=None):
    return {"object": "list", "data": rows, "list_metadata": {"after": after}}

class Consent(unittest.TestCase):
    def test_read_only_and_cancel_observed_schema(self):
        calls = []
        def req(method, path):
            calls.append((method, path))
            return response([record()])
        self.assertIn("resource unreported", m.run(req, "user_A", "user_B", m.STAGING_CLIENT))
        self.assertIn("Cancelled", m.run(req, "user_A", "user_B", m.STAGING_CLIENT, True))
        self.assertTrue(all(method == "GET" and "/user_B/" in path for method, path in calls))

    def test_revoke_exact_secondary_only(self):
        calls = []
        def req(method, path):
            calls.append((method, path))
            if method == "DELETE":
                self.assertEqual(path, "/user_management/users/user_B/authorized_applications/conn_app_fixture")
                return None
            return response([] if any(x[0] == "DELETE" for x in calls) else [record()])
        self.assertIn("removed", m.run(req, "user_A", "user_B", m.STAGING_CLIENT, True, lambda: True))
        self.assertEqual([x[0] for x in calls], ["GET", "GET", "DELETE", "GET"])

    def test_optional_fields_are_not_scope_evidence(self):
        self.assertEqual(m.select_companion([record()], m.STAGING_CLIENT)[2], "missing")
        self.assertIsNone(m.select_companion([record(oauth_resource=None)], m.STAGING_CLIENT)[2])
        self.assertEqual(m.select_companion([record(oauth_resource=m.RESOURCE)], m.STAGING_CLIENT)[2], m.RESOURCE)
        for rows in ([], [record(), record()], [record(oauth_resource="https://wrong.test")],
                     [record(granted_scopes=["openid", "profile"])], [record(org_id="org_fixture")],
                     [record(organization_id="org_fixture")]):
            with self.assertRaises(m.Refused):
                m.select_companion(rows, m.STAGING_CLIENT)

    def test_exact_client_callback_and_first_party(self):
        for patch in ({"client_id":"client_other"}, {"is_first_party":False}, {"uses_pkce":False},
                      {"redirect_uris":[{"uri":"https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.chromiumapp.org/oauth/companion"}]},
                      {"redirect_uris":[]}, {"application_type":"m2m"}):
            row = record()
            row["application"].update(patch)
            with self.assertRaises(m.Refused):
                m.select_companion([row], m.STAGING_CLIENT)
        for a,b,c in (("user_A","user_A",m.STAGING_CLIENT),("user_A","user_B","client_other")):
            with self.assertRaises(m.Refused):
                m.run(lambda *_: self.fail("no request"), a, b, c, True)

    def test_provider_identifiers_are_opaque(self):
        row = record(id="opaque-record-id:fixture")
        row["application"]["id"] = "app_fixture-with-hyphen"
        self.assertEqual(m.select_companion([row], m.STAGING_CLIENT)[:2],
                         ("app_fixture-with-hyphen", "opaque-record-id:fixture"))
        for bad in ("", None, "../other", "app/other", "app%2Fother", "app?other", "x"*257):
            row = record()
            row["application"]["id"] = bad
            with self.assertRaisesRegex(m.Refused, "application path identifier"):
                m.select_companion([row], m.STAGING_CLIENT)
        for bad in ("", None, " ", "\n", "x"*513):
            with self.assertRaisesRegex(m.Refused, "authorization record identifier"):
                m.select_companion([record(id=bad)], m.STAGING_CLIENT)

    def test_paginated_and_changed_selection(self):
        results = iter([response([record()], "cursor"), response([record()])])
        self.assertEqual(len(m.authorization_rows(lambda *_: next(results), "user_B")), 2)
        changed = record()
        changed["application"]["id"] = "conn_app_other"
        for after in (changed, record(id="authorized_connect_app_other"), record(oauth_resource=m.RESOURCE)):
            results = iter([response([record()]), response([after])])
            def req(method, path):
                self.assertEqual(method, "GET")
                return next(results)
            with self.assertRaises(m.Refused):
                m.run(req, "user_A", "user_B", m.STAGING_CLIENT, True, lambda: True)

if __name__ == "__main__":
    unittest.main()
