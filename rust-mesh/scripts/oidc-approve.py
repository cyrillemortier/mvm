#!/usr/bin/env python3
"""Joue le rôle de l'HUMAIN dans le device flow (test uniquement) : ouvre l'URL de
vérification Keycloak, remplit le formulaire de connexion, valide.
Usage : oidc-approve.py <verification_uri_complete> <utilisateur> <mot de passe>
Code retour 0 si Keycloak confirme la connexion de l'appareil."""
import html, re, sys, urllib.error, urllib.parse, urllib.request

url, user, pw = sys.argv[1:4]
# Keycloak pose des cookies « Secure » même en http://127.0.0.1 (le cookiejar de Python les
# refuserait) : on gère donc les cookies et les redirections à la main.
cookies = {}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


op = urllib.request.build_opener(NoRedirect)


def fetch(u, data=None):
    body = urllib.parse.urlencode(data).encode() if data else None
    for _ in range(10):
        req = urllib.request.Request(u, data=body)
        if cookies:
            req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
        try:
            r = op.open(req, timeout=15)
        except urllib.error.HTTPError as e:
            r = e
        for c in r.headers.get_all("Set-Cookie") or []:
            k, _, v = c.split(";")[0].partition("=")
            cookies[k] = v
        if r.status in (301, 302, 303, 307):
            u, body = urllib.parse.urljoin(u, r.headers["Location"]), None
            continue
        return u, r.read().decode("utf-8", "replace")
    raise RuntimeError("trop de redirections")


def form_action(page, base):
    m = re.search(r'<form[^>]*action="([^"]+)"', page)
    return urllib.parse.urljoin(base, html.unescape(m.group(1))) if m else None


def hidden(page):
    return {
        html.unescape(n): html.unescape(v)
        for n, v in re.findall(r'<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"', page)
    }


cur, page = fetch(url)
for _ in range(4):
    if "kc-form-login" in page:
        cur, page = fetch(form_action(page, cur), {"username": user, "password": pw, "credentialId": ""})
        continue
    # page de consentement / confirmation éventuelle
    if 'name="accept"' in page:
        cur, page = fetch(form_action(page, cur), {**hidden(page), "accept": "Yes"})
        continue
    break
text = re.sub(r"<[^>]+>", " ", page)
if re.search(r"success|réussi|successful", text, re.I) and not re.search(r"invalid|incorrect|denied", text, re.I):
    print(f"connexion de l'appareil validée pour {user}")
    sys.exit(0)
print("échec de la validation :", re.sub(r"\s+", " ", text)[:300], file=sys.stderr)
sys.exit(1)
