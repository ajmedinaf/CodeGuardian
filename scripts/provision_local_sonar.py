#!/usr/bin/env python3
"""Prompt the owner once for local SonarQube login and provision Jenkins securely.

No credentials are printed or persisted in repository files. Only localhost
services are contacted. Jenkins encrypts the token as a Secret Text credential.
"""

import argparse
import base64
import getpass
from http.cookiejar import CookieJar
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, Request, build_opener
from xml.sax.saxutils import escape


class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise RuntimeError("Refusing to redirect credentials")


def localhost(url):
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in {"localhost", "127.0.0.1"}:
        raise ValueError("Only localhost HTTP services are supported")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("Credentials and queries are prohibited in URLs")
    return url.rstrip("/")


def json_response(opener, request):
    with opener.open(request, timeout=25) as response:
        return json.load(response)


def sonar_auth_headers(user, password):
    blob = base64.b64encode((user + ":" + password).encode("utf-8")).decode("ascii")
    return {"Authorization": "Basic " + blob,
            "Content-Type": "application/x-www-form-urlencoded"}


def sonar_token(base, user, password, token_name):
    data = urlencode({"name": token_name}).encode("ascii")
    req = Request(base + "/api/user_tokens/generate",
                  data=data, headers=sonar_auth_headers(user, password),
                  method="POST")
    result = json_response(build_opener(RejectRedirect()), req)
    token = result.get("token")
    if not isinstance(token, str) or not token:
        raise RuntimeError("SonarQube did not return a token")
    return token


def sonar_revoke(base, user, password, token_name):
    data = urlencode({"name": token_name}).encode("ascii")
    req = Request(base + "/api/user_tokens/revoke",
                  data=data, headers=sonar_auth_headers(user, password),
                  method="POST")
    with build_opener(RejectRedirect()).open(req, timeout=20):
        pass


def jenkins_store(base, token):
    # CSRF crumbs are bound to the JSESSIONID cookie. Preserve the cookie.
    session = build_opener(RejectRedirect(), HTTPCookieProcessor(CookieJar()))
    crumb = json_response(session, Request(base + "/crumbIssuer/api/json"))
    field, value = crumb.get("crumbRequestField"), crumb.get("crumb")
    if not isinstance(field, str) or not isinstance(value, str):
        raise RuntimeError("Jenkins failed to issue a CSRF crumb")
    xml = (
        "<org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>"
        "<scope>GLOBAL</scope>"
        "<id>sonarqube-token</id>"
        "<description>CodeGuardian local Jenkins SonarQube token</description>"
        "<secret>" + escape(token) + "</secret>"
        "</org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>"
    ).encode("utf-8")
    request = Request(
        base + "/credentials/store/system/domain/_/createCredentials",
        method="POST", data=xml,
        headers={field: value, "Content-Type": "application/xml"},
    )
    with session.open(request, timeout=25) as response:
        if response.status not in (200, 201):
            raise RuntimeError("Jenkins credential creation did not succeed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sonar-url", default="http://127.0.0.1:9000")
    parser.add_argument("--jenkins-url", default="http://127.0.0.1:8080")
    parser.add_argument("--sonar-user", default="admin")
    args = parser.parse_args()
    try:
        sonar = localhost(args.sonar_url)
        jenkins = localhost(args.jenkins_url)
        password = getpass.getpass("Local SonarQube account password: ")
        if not password:
            raise ValueError("Password is required")
        name = "codeguardian-jenkins-local-e2e"
        token = sonar_token(sonar, args.sonar_user, password, name)
        try:
            jenkins_store(jenkins, token)
        except Exception:
            try:
                sonar_revoke(sonar, args.sonar_user, password, name)
            except Exception:
                print("Jenkins failed: revoke the temporary token in SonarQube UI.")
            raise
        finally:
            token = ""
            password = ""
        print("SUCCESS: local Jenkins credential 'sonarqube-token' created.")
        print("No password or token was printed or saved to repository files.")
        return 0
    except HTTPError as exc:
        print("Setup failed (HTTP status %d). Check local Sonar login and permissions." % exc.code)
    except (URLError, OSError, RuntimeError, ValueError) as exc:
        print("Setup failed (%s)." % type(exc).__name__)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
