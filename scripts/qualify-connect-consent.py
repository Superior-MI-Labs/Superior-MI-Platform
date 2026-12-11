#!/usr/bin/env python3
"""Operator-only staging consent qualification. No hosted route, saved key or token.
Default is read-only. Run only in an explicitly coordinated B test window.
"""
import argparse
import getpass
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://api.workos.com"
RESOURCE = "https://openai-plugin.onrender.com/companion"
STAGING_CLIENT = "client_01M8SQSPFD8MW1Z8X178045V5D"
STAGING_CALLBACK = "https://dcphfalpppkbooifaphmhnkehdnmibal.chromiumapp.org/oauth/companion"
MAX_BYTES = 256 * 1024

class Refused(Exception):
    pass

def require(value, pattern):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise Refused("Invalid identifier or provider response.")
    return value

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Refused("Unexpected provider redirect.")

def transport(api_key):
    # No secrets in arguments, files, environment variables or error output.
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
    def request(method, path):
        if not path.startswith("/user_management/users/"):
            raise Refused("Unexpected management path.")
        req = urllib.request.Request(BASE + path, method=method, headers={
            "Authorization": "Bearer " + api_key, "Accept": "application/json",
            "Cache-Control": "no-store",
        })
        try:
            with opener.open(req, timeout=10) as res:
                if method == "DELETE":
                    if res.status != 204:
                        raise Refused("Unexpected revoke response; inspect provider state before retrying.")
                    return None
                raw = res.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise Refused("Management response too large.")
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            raise Refused("Management API returned HTTP " + str(exc.code) + ".") from None
        except (urllib.error.URLError, TimeoutError, ValueError):
            raise Refused("Management request failed or response invalid.") from None
    return request

def authorization_rows(request, user):
    path = "/user_management/users/" + require(user, r"user_[A-Za-z0-9]{1,128}") + "/authorized_applications"
    rows, seen = [], set()
    cursor = None
    for _ in range(20):
        params = {"limit": 100}
        if cursor is not None:
            params["after"] = cursor
        result = request("GET", path + "?" + urllib.parse.urlencode(params))
        if not isinstance(result, dict) or result.get("object") != "list" or not isinstance(result.get("data"), list):
            raise Refused("Unexpected authorization list.")
        rows.extend(result["data"])
        meta = result.get("list_metadata")
        if not isinstance(meta, dict):
            raise Refused("Missing pagination metadata.")
        cursor = meta.get("after")
        if cursor is None:
            return rows
        if not isinstance(cursor, str) or not cursor or len(cursor) > 512 or cursor in seen:
            raise Refused("Invalid authorization pagination.")
        seen.add(cursor)
    raise Refused("Authorization list exceeds safe inspection limit.")

def select_companion(rows, client):
    if client != STAGING_CLIENT:
        raise Refused("Not the registered staging extension client.")
    matching = []
    for row in rows:
        if not isinstance(row, dict) or row.get("object") != "authorized_connect_application" or not isinstance(row.get("application"), dict):
            raise Refused("Unrecognized authorization record.")
        if row["application"].get("client_id") == client:
            matching.append(row)
    if len(matching) != 1:
        raise Refused("Expected exactly one authorization for the staging extension; no deletion.")
    row = matching[0]
    app = row["application"]
    # The management list is application-level in live staging. The provider
    # documents deletion as user/client-wide, never per-device/resource.
    # Missing and null fields are unreported, NOT verified absence/binding.
    resource = row.get("oauth_resource")
    if resource not in (None, RESOURCE) or row.get("granted_scopes") != ["openid"] or row.get("organization_id") is not None or row.get("org_id") is not None:
        raise Refused("Unexpected reported resource, organization or scopes; no deletion.")
    redirects = app.get("redirect_uris")
    if app.get("application_type") != "oauth" or app.get("uses_pkce") is not True or app.get("is_first_party") is not True or not isinstance(redirects, list) or len(redirects) != 1 or not isinstance(redirects[0], dict) or redirects[0].get("uri") != STAGING_CALLBACK:
        raise Refused("Unexpected staging companion application metadata.")
    # Only the nested application identifier enters the provider URL.
    # Treat provider identifiers as opaque; never infer an ID type from an
    # illustrative prefix. Require a path-safe application ID and a bounded
    # nonempty record ID for the pre-delete equality check.
    app_id = app.get("id")
    if not isinstance(app_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", app_id):
        raise Refused("Invalid application path identifier; no deletion.")
    record_id = row.get("id")
    if not isinstance(record_id, str) or not (1 <= len(record_id) <= 512) or not record_id.isprintable() or not record_id.strip():
        raise Refused("Invalid authorization record identifier; no deletion.")
    return (app_id, record_id, "missing" if "oauth_resource" not in row else resource)

def run(request, primary, secondary, client, revoke=False, confirm=lambda: False):
    require(primary, r"user_[A-Za-z0-9]{1,128}")
    require(secondary, r"user_[A-Za-z0-9]{1,128}")
    if primary == secondary:
        raise Refused("Primary and secondary must be distinct.")
    if client != STAGING_CLIENT:
        raise Refused("Not the registered staging extension client.")
    selection = select_companion(authorization_rows(request, secondary), client)
    app, _, resource = selection
    if not revoke:
        if resource in (None, "missing"):
            return "PASS: exact secondary client authorization found; resource unreported; client-wide test only; no change."
        return "PASS: exact secondary client authorization found; client-wide test only; no change."
    if not confirm():
        return "Cancelled; no change."
    # Re-read the exact selection before issuing the single authorized deletion.
    if select_companion(authorization_rows(request, secondary), client) != selection:
        raise Refused("Authorization changed; no deletion.")
    path = "/user_management/users/" + secondary + "/authorized_applications/" + app
    request("DELETE", path)
    remaining = authorization_rows(request, secondary)
    if any(isinstance(r, dict) and isinstance(r.get("application"), dict) and r["application"].get("client_id") == client for r in remaining):
        raise Refused("Provider deletion returned but authorization still listed; do not retry automatically.")
    return "PASS: provider authorization removed. Recheck the existing extension session immediately; do not sign out first."

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revoke-client-wide", action="store_true", help="Enable one separately confirmed disconnect of the secondary staging extension client across all resources and organizations.")
    args = parser.parse_args()
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        print("Refused: interactive local terminal required.", file=sys.stderr)
        return 1
    print("Staging only. Use a temporary staging management key; never a production key.")
    try:
        a = input("Primary WorkOS user ID (verify against existing gateway subject): ").strip()
        b = input("Secondary WorkOS user ID (verify against B qualification config): ").strip()
        client = STAGING_CLIENT
        print("Registered staging Browser Extension OAuth client selected.")
        key = getpass.getpass("Temporary staging WorkOS API key (hidden): ")
        if not re.fullmatch(r"sk_[A-Za-z0-9_-]{16,512}", key):
            raise Refused("Invalid API key format.")
        print("Test is user/client-wide only. Unreported fields do not establish resource or organization binding.")
        result = run(transport(key), a, b, client, args.revoke_client_wide, lambda: input(
            "This disconnects ALL consent for this SECONDARY user and extension client across resources and organizations. Type REVOKE SECONDARY COMPANION: "
        ) == "REVOKE SECONDARY COMPANION")
        print(result)
        return 0
    except (Refused, EOFError, KeyboardInterrupt) as exc:
        print("Stopped: " + (str(exc) if isinstance(exc, Refused) else "Cancelled."), file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
