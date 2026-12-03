#!/usr/bin/env python3
"""Score betterleaks configs on discovery-style snippets carrying synthetic secrets.

Usage: synthetic.py <betterleaks binary> <config.toml> [<config.toml> ...]

Each secret case records its secret substrings. A case is
  ok       every secret fully masked once findings are replaced (as the plugin does)
  PARTIAL  something was found but part of a secret survives
  MISS     nothing found
Clean cases are ok when nothing is found, FP otherwise. Never prints a secret value.
"""
import base64, json, random, secrets as rnd, string, subprocess, sys

SR = random.SystemRandom()
AN = string.ascii_letters + string.digits
def r(n, chars=AN): return ''.join(SR.choice(chars) for _ in range(n))
def hx(n): return rnd.token_hex(n // 2)
def b64(n): return base64.b64encode(rnd.token_bytes(n)).decode()

def cases():
    pem_body = "\n".join(b64(48) for _ in range(5))
    pem = f"-----BEGIN OPENSSH PRIVATE KEY-----\n{pem_body}\n-----END OPENSSH PRIVATE KEY-----"
    bcrypt = "$2a$14$" + r(53, AN + "./")
    pem_b64 = base64.b64encode(pem.encode()).decode()
    v = {k: f() for k, f in {
        'a': lambda: r(20), 'b': lambda: r(18), 'c': lambda: hx(64), 'd': lambda: r(32),
        'e': lambda: r(32), 'f': lambda: f"tskey-auth-{r(12)}-{r(30)}", 'g': lambda: "ghp_" + r(36),
        'h': lambda: r(20), 'i': lambda: r(20), 'j': lambda: r(20), 'k': lambda: r(32),
        'l': lambda: b64(30), 'm': lambda: r(20), 'n': lambda: r(40), 'o': lambda: r(40),
        'p': lambda: r(40, AN + "_-"), 'q': lambda: b64(18), 's': lambda: r(16, string.ascii_uppercase + '234567'),
        't': lambda: r(40, AN + "/+"), 'u': lambda: r(20), 'w': lambda: r(20), 'x': lambda: b64(32),
        'y': lambda: b64(32), 'z': lambda: r(20),
        'jw': lambda: f"eyJ{r(30)}.eyJ{r(60)}.{r(43)}", 'age': lambda: "AGE-SECRET-KEY-1" + r(58, string.ascii_uppercase + string.digits),
        'ini': lambda: r(20), 'hash1': lambda: f"{r(8)}#{r(10)}", 'sp': lambda: f"{r(8)} {r(10)}",
        'mq': lambda: r(20), 'np': lambda: r(36), 'pg': lambda: r(16),
    }.items()}
    return [
        ("env POSTGRES_PASSWORD", f"POSTGRES_PASSWORD={v['a']}", [v['a']]),
        ("env DB_PASS", f"DB_PASS={v['b']}", [v['b']]),
        ("env SECRET_KEY_BASE (hex)", f"SECRET_KEY_BASE={v['c']}", [v['c']]),
        ("env JWT_SECRET_KEY", f"JWT_SECRET_KEY={v['d']}", [v['d']]),
        ("env ENCRYPTION_KEY", f"ENCRYPTION_KEY={v['e']}", [v['e']]),
        ("env TS_AUTHKEY tailscale", f"TS_AUTHKEY={v['f']}", [v['f']]),
        ("env export GITHUB_TOKEN", f"export GITHUB_TOKEN={v['g']}", [v['g']]),
        ("compose yaml MYSQL_ROOT_PASSWORD", f"    environment:\n      MYSQL_ROOT_PASSWORD: {v['h']}", [v['h']]),
        ("docker inspect Env array", f'"Env": ["PATH=/usr/bin", "REDIS_PASSWORD={v["i"]}", "TZ=UTC"]', [v['i']]),
        ("json password", f'{{"user": "app", "password": "{v["j"]}"}}', [v['j']]),
        ("json api_key", f'{{"api_key": "{v["k"]}", "region": "us"}}', [v['k']]),
        ("docker config.json auth b64", f'{{"auths": {{"ghcr.io": {{"auth": "{v["l"]}"}}}}}}', [v['l']]),
        ("conn URI postgres", f"DATABASE_URL=postgres://app:{v['m']}@db:5432/app", [v['m']]),
        ("Authorization Bearer header", f"Authorization: Bearer {v['n']}", [v['n']]),
        ("curl -H Authorization", f"curl -H 'Authorization: Bearer {v['o']}' https://api.example.com", [v['o']]),
        ("Caddy basicauth bcrypt", f"basicauth /admin/* {{\n\tadmin {bcrypt}\n}}", [bcrypt]),
        ("Caddy dns cloudflare literal", f"tls {{\n\tdns cloudflare {v['p']}\n}}", [v['p']]),
        ("k8s secret yaml data", f"data:\n  password: {v['q']}\n  username: YWRtaW4=", [v['q']]),
        ("k8s tls.key b64 PEM", f"data:\n  tls.crt: {b64(60)}\n  tls.key: {pem_b64}", [pem_b64]),
        ("PEM private key block", pem, [pem_body]),
        ("AWS key pair", f"aws_access_key_id = AKIA{v['s']}\naws_secret_access_key = {v['t']}", ["AKIA" + v['s'], v['t']]),
        ("ps --password flag", f"root  1234  /usr/bin/backup --user app --password {v['u']} --host db", [v['u']]),
        (".netrc one line", f"machine api.example.com login app password {v['w']}", [v['w']]),
        ("WireGuard PrivateKey", f"[Interface]\nPrivateKey = {v['x']}\nAddress = 10.8.0.2/24", [v['x']]),
        ("WireGuard PresharedKey", f"[Peer]\nPresharedKey = {v['y']}", [v['y']]),
        ("HA secrets.yaml mqtt_password", f"mqtt_password: {v['mq']}", [v['mq']]),
        ("HA long-lived token JWT", f"ha_token: {v['jw']}", [v['jw']]),
        ("age secret key", f"# created: 2026-01-01\n{v['age']}", [v['age']]),
        ("ini password equals", f"[database]\npassword = {v['ini']}", [v['ini']]),
        ("password with hash char", f"SMTP_PASSWORD={v['hash1']}", [v['hash1']]),
        ("quoted password with space", f'ADMIN_PASSWORD="{v["sp"]}"', [v['sp']]),
        ("npmrc authToken", f"//registry.npmjs.org/:_authToken=npm_{v['np']}", ["npm_" + v['np']]),
        ("pgpass line", f"db.internal:5432:app:app:{v['pg']}", [v['pg']]),
    ], [
        ("ref ${VAR}", "POSTGRES_PASSWORD=${POSTGRES_PASSWORD}"),
        ("ref {env.VAR}", "api_token {env.CF_API_TOKEN}"),
        ("placeholder changeme", "password: changeme"),
        ("_FILE path", "DB_PASSWORD_FILE=/run/secrets/db_password"),
        ("credentials path", "GOOGLE_APPLICATION_CREDENTIALS=/etc/gcp/credentials.json"),
        ("AUTH_METHOD=oauth2", "AUTH_METHOD=oauth2"),
        ("auth: required", "auth: required"),
        ("helm existingSecret name", "  existingSecret: my-release-postgresql"),
        ("k8s secretName", "      secretName: db-credentials-tls"),
        ("token TTL", "TOKEN_EXPIRY=3600"),
        ("git sha", f"GIT_COMMIT={hx(40)}"),
        ("image digest", f"image: ghcr.io/acme/app@sha256:{hx(64)}"),
        ("password hash algo", "password_hashing: argon2id"),
        ("uuid id", "REQUEST_ID=6f1c2d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f"),
        ("k8s secret keys only", '["password","username"]'),
        ("key-only form «set»", "POSTGRES_PASSWORD=«set»"),
        ("already-redacted marker", "POSTGRES_PASSWORD=«redacted: 20 chars · env-assignment-secret»"),
        ("env PWD / OLDPWD", "PWD=/home/user/projects\nOLDPWD=/home/user"),
        ("prose about passwords", "Reset your password using the link we sent. The token expires in one hour."),
        ("label in parens", "ini password = (space)"),
        ("age public recipient", "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"),
        ("ssh public key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@host"),
        ("AGE-PLUGIN-SE identity ref", "AGE-PLUGIN-SE-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQS"),
    ]

def scan(bin_, cfg, text):
    p = subprocess.run([bin_, "stdin", "--config", cfg, "--report-format", "json", "--report-path", "-",
                        "--no-banner", "--no-color", "--log-level", "fatal"],
                       input=text.encode(), capture_output=True, timeout=30)
    return json.loads(p.stdout or b"[]") or []

def redact(text, findings):
    for s in sorted({f.get("Secret", "") for f in findings if len(f.get("Secret", "")) >= 4}, key=len, reverse=True):
        text = text.replace(s, "«R»")
    return text

def main():
    bin_, cfgs = sys.argv[1], sys.argv[2:]
    secret_cases, clean_cases = cases()
    names = [c.rsplit('/', 1)[-1].replace('.toml', '')[:16] for c in cfgs]
    score = {c: dict(ok=0, partial=0, miss=0, quiet=0, fp=0) for c in cfgs}
    print(f"{'case':36}" + "".join(f"{n:>26}" for n in names))
    for name, text, secrets in secret_cases:
        row = f"S {name:34}"
        for c in cfgs:
            f = scan(bin_, c, text)
            out = redact(text, f)
            rules = ','.join(sorted({x.get('RuleID', '?') for x in f}))[:18]
            if not f: cell, k = "MISS", "miss"
            elif any(s[:len(s)//2] in out or s[len(s)//2:] in out for s in secrets): cell, k = "PARTIAL " + rules, "partial"
            else: cell, k = "ok " + rules, "ok"
            score[c][k] += 1
            row += f"{cell[:25]:>26}"
        print(row)
    for name, text in clean_cases:
        row = f"c {name:34}"
        for c in cfgs:
            f = scan(bin_, c, text)
            k = "fp" if f else "quiet"
            score[c][k] += 1
            row += f"{('FP ' + ','.join(sorted({x.get('RuleID','?') for x in f})))[:25] if f else 'ok':>26}"
        print(row)
    for c, n in zip(cfgs, names):
        s = score[c]
        print(f"{n}: secrets ok {s['ok']}/{len(secret_cases)} (partial {s['partial']}, miss {s['miss']}); "
              f"false positives {s['fp']}/{len(clean_cases)}")

main()
