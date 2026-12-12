#!/usr/bin/env python3
"""End-to-end test: a throwaway Jellyfin with Doorman + mock_idp.py.

    python3 tests/e2e.py --jellyfin http://127.0.0.1:8096 --idp http://127.0.0.1:9000 --media <dir with movies/ kids/>

Runs the startup wizard on a fresh server, so point it only at a disposable instance.
"""
import argparse
import html
import http.cookiejar
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

AUTH = 'MediaBrowser Client="e2e", Device="e2e", DeviceId="e2e-{dev}", Version="1.0"{tok}'
PLUGIN_ID = "5b1c3f0e-6d2a-4c8e-9f47-2a7d0e9b81c4"
RESULTS = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Http:
    """Tiny client. Keeps cookies, doesn't follow redirects unless asked."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)

    def req(self, method, url, body=None, headers=None, form=False):
        headers = dict(headers or {})
        data = None
        if body is not None:
            if form:
                data = urllib.parse.urlencode(body).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                data = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
        r = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self.opener.open(r) as resp:
                return resp.status, dict(resp.headers), resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode()

    def follow(self, url, max_hops=6):
        """GET and follow redirects, returning the final (status, url, body)."""
        for _ in range(max_hops):
            st, h, b = self.req("GET", url)
            if st in (301, 302, 303, 307, 308):
                url = urllib.parse.urljoin(url, h["Location"])
                continue
            return st, url, b
        raise RuntimeError("too many redirects")


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  -> " + str(detail)[:400]))


def jget(s, url, token, dev="admin"):
    st, _, b = s.req("GET", url, headers={"Authorization": AUTH.format(dev=dev, tok=', Token="%s"' % token), "Accept": "application/json"})
    return st, (json.loads(b) if b and b.strip()[:1] in "[{" else b)


def jsend(s, method, url, token, body, dev="admin"):
    st, _, b = s.req(method, url, body, headers={"Authorization": AUTH.format(dev=dev, tok=', Token="%s"' % token), "Accept": "application/json"})
    return st, (json.loads(b) if b and b.strip()[:1] in "[{" else b)


def login_password(jf, user, pw, dev="pw"):
    s = Http()
    st, _, b = s.req("POST", jf + "/Users/AuthenticateByName", {"Username": user, "Pw": pw},
                     headers={"Authorization": AUTH.format(dev=dev, tok=""), "Accept": "application/json"})
    return st, (json.loads(b) if st == 200 else b)


def sso(jf, idp, user, purpose=None, code=None):
    """Run the browser part of the OIDC flow. Returns (session, final status, final url, body)."""
    s = Http()
    s.req("POST", idp + "/mock/next-user", user)
    q = {}
    if purpose:
        q["purpose"] = purpose
    if code:
        q["code"] = code
    url = jf + "/Doorman/Start/mock" + ("?" + urllib.parse.urlencode(q) if q else "")
    st, final, body = s.follow(url)
    return s, st, final, body


def web_login(jf, idp, user):
    s, st, final, body = sso(jf, idp, user)
    m = re.search(r'var ticket = "([^"]+)"', body)
    if st != 200 or not m:
        return None, st, body
    ticket = json.loads('"' + m.group(1) + '"')
    st2, _, b2 = s.req("POST", jf + "/Doorman/Session", {"ticket": ticket, "deviceId": "browser-" + user["sub"], "deviceName": "Firefox", "appName": "Jellyfin Web", "appVersion": "12.4.0"})
    return (json.loads(b2) if st2 == 200 else None), st2, b2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jellyfin", default="http://127.0.0.1:8096")
    ap.add_argument("--idp", default="http://127.0.0.1:9000")
    ap.add_argument("--media", required=True)
    a = ap.parse_args()
    jf, idp = a.jellyfin.rstrip("/"), a.idp.rstrip("/")
    s = Http()

    # ---- startup wizard + admin token
    s.req("GET", jf + "/Startup/User")
    s.req("POST", jf + "/Startup/Configuration", {"ServerName": "Jellyfin", "UICulture": "en-US", "MetadataCountryCode": "US", "PreferredMetadataLanguage": "en"})
    st, _, b = s.req("POST", jf + "/Startup/User", {"Name": "admin", "Password": "adminpw"})
    s.req("POST", jf + "/Startup/RemoteAccess", {"EnableRemoteAccess": True})
    s.req("POST", jf + "/Startup/Complete")
    st, admin = login_password(jf, "admin", "adminpw", "admin")
    check("wizard + admin password login", st == 200, admin)
    tok = admin["AccessToken"]

    # ---- libraries
    for name, sub in (("Movies", "movies"), ("Kids", "kids")):
        q = urllib.parse.urlencode({"name": name, "collectionType": "movies", "paths": a.media.rstrip("/") + "/" + sub, "refreshLibrary": "false"})
        jsend(s, "POST", jf + "/Library/VirtualFolders?" + q, tok, {"LibraryOptions": {}})
    st, folders = jget(s, jf + "/Library/VirtualFolders", tok)
    libs = {f["Name"]: f["ItemId"] for f in folders}
    check("two libraries created", set(libs) >= {"Movies", "Kids"}, folders)

    # ---- plugin config
    st, cfg = jget(s, jf + "/Plugins/%s/Configuration" % PLUGIN_ID, tok)
    check("read plugin config", st == 200, cfg)
    cfg["Providers"] = [{
        "Id": "mock", "DisplayName": "Mock IdP", "Enabled": True, "Issuer": idp, "ClientId": "jellyfin", "ClientSecret": "test-secret",
        "Scopes": "openid profile email groups", "UsernameClaim": "preferred_username", "GroupsClaim": "groups", "UseUserInfo": True,
        "AutoCreateUsers": True, "LinkByUsername": True, "AllowedGroups": ["jellyfin-users", "jellyfin-admins", "kids"],
        "AdminGroups": ["jellyfin-admins"], "ManageLibraryAccess": True, "AllLibrariesGroups": ["jellyfin-users"],
        "LibraryMappings": [{"Group": "kids", "Libraries": [libs["Kids"]]}], "DefaultLibraries": [], "AllowHttpIssuer": True,
    }]
    st, b = jsend(s, "POST", jf + "/Plugins/%s/Configuration" % PLUGIN_ID, tok, cfg)
    check("save plugin config", st in (200, 204), b)

    st, br = jget(s, jf + "/Branding/Configuration", tok)
    check("e2e client gets no button HTML", "Doorman/Start" not in (br.get("LoginDisclaimer") or ""), br)
    web_hdr = {"Authorization": AUTH.format(dev="web1", tok="").replace('Client="e2e"', 'Client="Jellyfin Web"'), "Accept": "application/json"}
    st, _, b = s.req("GET", jf + "/Branding/Configuration", headers=web_hdr)
    check("web client gets Doorman button", "Doorman/Start/mock" in (json.loads(b).get("LoginDisclaimer") or ""), b)
    sw_hdr = {"Authorization": AUTH.format(dev="tv0", tok="").replace('Client="e2e"', 'Client="Swiftfin tvOS"'), "Accept": "application/json"}
    st, _, b = s.req("GET", jf + "/Branding/Configuration", headers=sw_hdr)
    sw = json.loads(b).get("LoginDisclaimer") or ""
    check("Swiftfin gets no button HTML", "<" not in sw, b)
    check("Swiftfin gets Quick Connect hint", "Quick Connect" in sw and "/Doorman/Device" in sw, b)
    st, adm = jget(s, jf + "/System/Configuration/branding", tok)
    check("stored disclaimer has no button HTML", "doorman:start" not in (adm.get("LoginDisclaimer") or ""), adm)

    st, info = jget(s, jf + "/Doorman/Admin/Info", tok)
    check("admin info endpoint", st == 200 and info["callbackTemplate"].endswith("/Doorman/Callback/{id}"), info)
    st, _ = jget(s, jf + "/Doorman/Admin/Info", "bad-token")
    check("admin endpoint rejects bad token", st == 401, st)

    # ---- web SSO: new user auto-created with all libraries
    alice = {"sub": "u-alice", "preferred_username": "alice", "email": "alice@example.com", "groups": ["jellyfin-users"]}
    res, st, b = web_login(jf, idp, alice)
    check("web SSO login creates session", res and res.get("AccessToken"), (st, b))
    if res:
        st, me = jget(s, jf + "/Users/Me", res["AccessToken"], "browser-u-alice")
        check("token works, user is alice", st == 200 and me["Name"] == "alice", me)
        check("alice gets all libraries", me["Policy"]["EnableAllFolders"] is True, me["Policy"])
        check("alice moved to Doorman provider", me["Policy"]["AuthenticationProviderId"].endswith("DoormanAuthenticationProvider"), me["Policy"])
        check("alice is not admin", me["Policy"]["IsAdministrator"] is False, me["Policy"])

    # ---- kids group → only Kids library
    kid = {"sub": "u-kid", "preferred_username": "kiddo", "groups": ["kids"]}
    res, st, b = web_login(jf, idp, kid)
    check("kid SSO login", res, (st, b))
    if res:
        st, me = jget(s, jf + "/Users/Me", res["AccessToken"], "browser-u-kid")
        pol = me["Policy"]
        check("kid limited to Kids library", pol["EnableAllFolders"] is False and pol["EnabledFolders"] == [libs["Kids"]], pol)

    # ---- not in allowed group → denied
    _, st, final, body = sso(jf, idp, {"sub": "u-eve", "preferred_username": "eve", "groups": ["other"]})
    check("user outside allowed groups is denied", st == 403 and "not allowed" in body, (st, body[:200]))

    # ---- linking to existing admin needs approval
    adm = {"sub": "u-admin", "preferred_username": "admin", "groups": ["jellyfin-admins"]}
    _, st, final, body = sso(jf, idp, adm)
    check("link to admin account waits for approval", st == 403 and "approve" in body, (st, body[:200]))
    st, pending = jget(s, jf + "/Doorman/Admin/Pending", tok)
    check("pending approval listed", st == 200 and len(pending) == 1 and pending[0]["Username"] == "admin", pending)
    if pending:
        st, b = jsend(s, "POST", jf + "/Doorman/Admin/Pending/%s/Approve" % pending[0]["Id"], tok, {})
        check("approve pending link", st == 200, b)
    res, st, b = web_login(jf, idp, adm)
    check("admin SSO login after approval", res, (st, b))
    st, admin2 = login_password(jf, "admin", "adminpw", "admin2")
    check("admin keeps local password", st == 200, admin2)

    # ---- second identity can't claim an already linked account by name
    _, st, final, body = sso(jf, idp, {"sub": "u-alice-2", "preferred_username": "alice", "groups": ["jellyfin-users"]})
    check("second identity can't take over linked account", st == 403 and "already linked" in body, (st, body[:200]))

    # ---- Quick Connect bridge
    tv = Http()
    tv_auth = {"Authorization": AUTH.format(dev="tv1", tok="").replace('Client="e2e"', 'Client="Swiftfin"'), "Accept": "application/json"}
    st, _, b = tv.req("POST", jf + "/QuickConnect/Initiate", None, headers=tv_auth)
    check("TV starts Quick Connect", st == 200, b)
    if st == 200:
        qc = json.loads(b)
        code, secret = qc.get("Code") or qc.get("code"), qc.get("Secret") or qc.get("secret")
        phone, st, final, body = sso(jf, idp, alice, purpose="device", code=code)
        check("device page after SSO pre-fills code", st == 200 and 'value="%s"' % code in body, (st, final, body[:300]))
        st, _, b = phone.req("POST", jf + "/Doorman/Device/Authorize", {"code": code})
        check("authorize without CSRF header is refused", st == 400, (st, b))
        st, _, b = phone.req("POST", jf + "/Doorman/Device/Authorize", {"code": code}, headers={"X-Doorman": "1"})
        check("phone approves the code", st == 200, (st, b))
        st, _, b = tv.req("POST", jf + "/Users/AuthenticateWithQuickConnect", {"Secret": secret}, headers=tv_auth)
        ok = st == 200 and (json.loads(b).get("User") or json.loads(b).get("user") or {}).get("Name", (json.loads(b).get("user") or {}).get("name")) == "alice"
        check("TV gets a session as alice", ok, (st, b[:300]))
        st, _, b = phone.req("POST", jf + "/Doorman/Device/Authorize", {"code": "999999"}, headers={"X-Doorman": "1"})
        check("unknown code gives 404", st == 404, (st, b))
        st, _, b = Http().req("POST", jf + "/Doorman/Device/Authorize", {"code": code}, headers={"X-Doorman": "1"})
        check("authorize without Doorman cookie is refused", st == 401, (st, b))

    # ---- app passwords
    phone, st, final, body = sso(jf, idp, alice, purpose="passwords")
    check("passwords page after SSO", st == 200 and "App passwords" in body, (st, final))
    st, _, b = phone.req("POST", jf + "/Doorman/Api/AppPasswords", {"label": "Living room Infuse"}, headers={"X-Doorman": "1"})
    check("create app password", st == 200, (st, b))
    if st == 200:
        created = json.loads(b)
        pw = created["password"]
        check("app password format", re.fullmatch(r"[a-z2-9]{4}(-[a-z2-9]{4}){3}", pw), pw)
        st, r = login_password(jf, "alice", pw, "infuse")
        check("Infuse-style login with app password", st == 200 and r["User"]["Name"] == "alice", (st, r))
        st, r = login_password(jf, "alice", pw.upper().replace("-", ""), "infuse2")
        check("app password works without dashes / in caps", st == 200, (st, r))
        st, r = login_password(jf, "alice", "wrong-pass-word-xxxx", "infuse3")
        check("wrong app password rejected", st == 401, (st, r))
        st, _, b = phone.req("GET", jf + "/Doorman/Api/AppPasswords")
        lst = json.loads(b)
        check("list shows last used", st == 200 and lst["passwords"][0]["LastUsed"], lst)
        st, _, b = phone.req("DELETE", jf + "/Doorman/Api/AppPasswords/" + created["Id"], headers={"X-Doorman": "1"})
        check("revoke app password", st == 200, (st, b))
        st, r = login_password(jf, "alice", pw, "infuse4")
        check("revoked app password rejected", st == 401, (st, r))

    # ---- access removed → disabled; restored → enabled
    _, st, _, body = sso(jf, idp, {"sub": "u-kid", "preferred_username": "kiddo", "groups": []})
    check("kid removed from groups is denied", st == 403, (st, body[:200]))
    st, users = jget(s, jf + "/Users", tok)
    kid_user = next(u for u in users if u["Name"] == "kiddo")
    check("kid account disabled", kid_user["Policy"]["IsDisabled"] is True, kid_user["Policy"])
    res, st, b = web_login(jf, idp, kid)
    check("kid back in group can sign in again", res, (st, b))

    # ---- replay / state checks
    st, _, body = Http().req("GET", jf + "/Doorman/Callback/mock?code=x&state=forged")
    check("forged state rejected", st == 400, st)
    st, _, b = Http().req("POST", jf + "/Doorman/Session", {"ticket": "nope"})
    check("bad ticket rejected", st == 401, (st, b))

    # ---- links admin view
    st, links = jget(s, jf + "/Doorman/Admin/Links", tok)
    check("links listed", st == 200 and {l["Username"] for l in links} >= {"alice", "kiddo", "admin"}, links)

    failed = [n for n, ok in RESULTS if not ok]
    print("\n%d passed, %d failed" % (len(RESULTS) - len(failed), len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
