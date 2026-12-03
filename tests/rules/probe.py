#!/usr/bin/env python3
"""Probe realistic secrets placed where v5's new allowlists could release them.
Usage: probe.py <betterleaks> <cfg>...   Prints masked/RELEASED per case; never prints values."""
import json, random, string, subprocess, sys
SR = random.SystemRandom()
def r(n, cs=string.ascii_letters + string.digits): return ''.join(SR.choice(cs) for _ in range(n))
lo = string.ascii_lowercase; lod = lo + string.digits

def cases():
    jwt = f"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ{r(70)}.{r(43, string.ascii_letters + string.digits + '_-')}"
    kube = f"{r(6, lod)}.{SR.choice(lo)}{r(15, lod)}"
    return [
        # (name, text, expect_masked)
        ("yaml bare PascalCase password", "password: SuperSecretHorse", True),
        ("yaml password w/ digits", f"password: {r(4, lo)}{r(4)}9", True),
        ("yaml kebab passphrase", "mqtt_password: correct-horse-battery", True),
        ("HA wifi password quoted", 'wifi_password: "Summer2024!"', True),
        ("env no-space mixed", f"DB_PASSWORD={r(12)}", True),
        ("env no-space letters + comma", "password=letmein,", False),
        ("unquoted JWT under token", f"token: {jwt}", True),
        ("kubeadm bootstrap token", f"token: {kube}", True),
        ("kubeadm token join flag", f"kubeadm join 10.0.0.1:6443 --token {kube} --discovery-token-ca-cert-hash sha256:{r(64, '0123456789abcdef')}", True),
        ("dotted mixed secret unquoted", f"client_secret: {r(10)}.{r(12)}", True),
        ("python kwarg literal", f'requests.post(url, auth=("user", "{r(14)}"))', True),
        ("python kwarg quoted", f'login(password="{r(14)}")', True),
        ("go struct literal", f'cfg := Config{{Password: "{r(16)}"}}', True),
        ("ts object literal", f"const opts = {{ apiKey: '{r(24)}', region: 'eu' }}", True),
        ("compose literal", f"      POSTGRES_PASSWORD: {r(16)}", True),
        ("helm values literal", f"  auth:\n    password: {r(16)}", True),
        ("ALL_CAPS literal password", "DB_PASSWORD=MY_SECRET_PASS", False),
        ("prose-looking passphrase", 'passphrase: "the cat sat on the mat"', False),
        ("url with token in path", f"webhook: https://hooks.slack.com/services/T{r(8, string.ascii_uppercase + string.digits)}/B{r(8, string.ascii_uppercase + string.digits)}/{r(24)}", True),
        ("url with query secret", f"callback: https://api.example.com/cb?sig={r(32)}", True),
        ("template literal with secret", f"const url = `https://x.io/?key={r(30)}`", True),
        ("bearer in code string", f'headers = {{"Authorization": "Bearer {r(40)}"}}', True),
        # should stay readable
        ("code: getpass()", "password = getpass.getpass()", False),
        ("code: kwarg passthrough", "client = Client(token=token, password=password)", False),
        ("ts type", "  sessionToken: string;", False),
        ("go composite", "AutoAuth: &AutoAuth{", False),
        ("helm template", 'password: "{{ .Values.auth.password }}"', False),
        ("HA !secret", "password: !secret mqtt_password", False),
        ("k8s secret ref", "  existingSecret: postgres-creds", False),
        ("bao reference", 'client_secret = "bao:secret/data/grafana/oidc#client_secret"', False),
    ]

def scan(b, cfg, text):
    p = subprocess.run([b, 'stdin', '--config', cfg, '--report-format', 'json', '--report-path', '-',
                        '--no-banner', '--no-color', '--log-level', 'fatal'], input=text.encode(), capture_output=True)
    return json.loads(p.stdout or b'[]') or []

b, cfgs = sys.argv[1], sys.argv[2:]
print(f"{'case':34}{'want':>8}" + ''.join(f"{c.split('/')[-1]:>22}" for c in cfgs))
for name, text, want in cases():
    row = f"{name:34}{('mask' if want else 'keep'):>8}"
    for c in cfgs:
        f = scan(b, c, text)
        got = 'masked' if f else 'RELEASED'
        flag = '' if (bool(f) == want) else ' ✗'
        rules = ','.join(sorted({x['RuleID'] for x in f}))[:12]
        row += f"{(got + (' ' + rules if f else '') + flag)[:21]:>22}"
    print(row)
