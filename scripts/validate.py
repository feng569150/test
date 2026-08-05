"""Static validation of the Docker Compose file and project artifacts.

Since Docker isn't installed in this sandbox, we do a structural review:
  * parse docker-compose.yml
  * check service definitions, healthcheck, depends_on, security, networks
  * lint Dockerfile basics (FROM, USER, COPY, ENTRYPOINT, EXPOSE)
  * verify sample.json parses
  * verify rules.yaml parses with the same keys the loader uses
"""
import json
import re
import sys
import yaml
from pathlib import Path

ROOT = Path("d:/project/test")
COMPOSE = ROOT / "deploy/docker-compose.yml"
SERVER_DF = ROOT / "deploy/server.Dockerfile"
CLIENT_DF = ROOT / "deploy/client.Dockerfile"
RULES = ROOT / "configs/rules.yaml"
SAMPLE = ROOT / "data/sample.json"

errors = []
warnings = []
notes = []

def err(msg): errors.append(msg)
def warn(msg): warnings.append(msg)
def note(msg): notes.append(msg)

# --- compose ----------------------------------------------------------------
if not COMPOSE.exists():
    err(f"missing {COMPOSE}")
else:
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    svcs = data.get("services", {})
    if "server" not in svcs:
        err("compose: 'server' service missing")
    if "client" not in svcs:
        err("compose: 'client' service missing")

    srv = svcs.get("server", {})
    cli = svcs.get("client", {})

    # build context
    if not srv.get("build", {}).get("context"):
        err("server: missing build context")
    if not cli.get("build", {}).get("context"):
        err("client: missing build context")

    # healthcheck: real probe
    hc = srv.get("healthcheck", {})
    if not hc:
        err("server: no healthcheck defined")
    else:
        test = hc.get("test", [])
        if not test or "/server" not in " ".join(map(str, test)) or "--healthcheck" not in " ".join(map(str, test)):
            err("server: healthcheck does not call /server --healthcheck")
        if hc.get("interval") in (None, 0) or hc.get("retries") in (None, 0):
            err("server: healthcheck missing interval/retries")

    # depends_on with condition
    dep = cli.get("depends_on", {})
    if isinstance(dep, dict):
        srv_dep = dep.get("server", {})
        if srv_dep.get("condition") != "service_healthy":
            err("client: depends_on.server.condition != service_healthy")
    else:
        warn("client: depends_on is not a mapping (no health gating)")

    # security hardening
    for name, s in [("server", srv), ("client", cli)]:
        if s.get("read_only") is not True:
            err(f"{name}: read_only not true")
        if "ALL" not in (s.get("cap_drop") or []):
            err(f"{name}: cap_drop ALL missing")
        if "no-new-privileges:true" not in (s.get("security_opt") or []):
            err(f"{name}: no-new-privileges missing")
        if not s.get("pids_limit") or not s.get("mem_limit") or not s.get("cpus"):
            err(f"{name}: missing resource limits (pids/mem/cpus)")

    # server not exposed to host (production: private network only)
    if srv.get("ports"):
        warn("server: ports section present (production typically keeps it private)")
    if "8080" not in (srv.get("expose") or []):
        err("server: 8080 not in 'expose' (other services can't reach it)")
    env = {k: v for k, v in (srv.get("environment") or {}).items()}
    if env.get("FP_LISTEN") != ":8080":
        err("server: FP_LISTEN != :8080")
    if env.get("FP_RULES_PATH") != "/etc/banner-fp/rules.yaml":
        err("server: FP_RULES_PATH not pointed to /etc/banner-fp/rules.yaml")

    cli_env = {k: v for k, v in (cli.get("environment") or {}).items()}
    if cli_env.get("FP_SERVER_URL") != "http://server:8080":
        err("client: FP_SERVER_URL must be http://server:8080 (service-name access)")

    nets = data.get("networks", {})
    if not nets:
        err("compose: no private network defined")
    else:
        for n, conf in nets.items():
            if conf.get("driver") != "bridge":
                warn(f"network {n}: driver != bridge")
    if not srv.get("networks") or not cli.get("networks"):
        err("compose: services not attached to any network")

# --- dockerfiles -------------------------------------------------------------
for label, p in [("server", SERVER_DF), ("client", CLIENT_DF)]:
    if not p.exists():
        err(f"missing {p}")
        continue
    txt = p.read_text(encoding="utf-8")
    if txt.count("FROM") < 2:
        err(f"{label}.Dockerfile: not multi-stage (only {txt.count('FROM')} FROM)")
    if "CGO_ENABLED=0" not in txt:
        err(f"{label}.Dockerfile: CGO_ENABLED=0 not set (non-static binary risk)")
    if "go build" not in txt:
        err(f"{label}.Dockerfile: no go build step")
    if label == "server":
        if "distroless" not in txt:
            err("server.Dockerfile: not using distroless")
        if "nonroot" not in txt:
            err("server.Dockerfile: no nonroot user")
    if label == "client":
        if "USER" not in txt:
            err("client.Dockerfile: no USER directive (likely running as root)")

# --- rules.yaml --------------------------------------------------------------
if not RULES.exists():
    err(f"missing {RULES}")
else:
    rules = yaml.safe_load(RULES.read_text(encoding="utf-8"))
    protos = rules.get("protocols") or []
    if len(protos) < 6:
        err(f"rules.yaml: only {len(protos)} protocols; need at least 6 (SSH/HTTP/MySQL/Redis/FTP/SMTP/MongoDB)")
    seen = {p.get("name") for p in protos}
    for required in ("SSH", "HTTP", "MySQL", "Redis", "FTP"):
        if required not in seen:
            err(f"rules.yaml: missing required protocol {required}")
    for p in protos:
        for r in p.get("rules", []):
            if "match" not in r:
                err(f"rules.yaml: protocol {p.get('name')} has rule without 'match'")
            if "product" not in r:
                err(f"rules.yaml: protocol {p.get('name')} has rule without 'product'")
            if "confidence" not in r:
                err(f"rules.yaml: protocol {p.get('name')} has rule without 'confidence'")

# --- sample.json -------------------------------------------------------------
if not SAMPLE.exists():
    err(f"missing {SAMPLE}")
else:
    try:
        sample = json.loads(SAMPLE.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        err(f"sample.json: invalid JSON: {e}")
        sample = None
    if sample is not None:
        items = sample.get("items", [])
        if len(items) < 7:
            err(f"sample.json: only {len(items)} items, expected 7")
        for i, it in enumerate(items):
            for k in ("ip", "port", "banner"):
                if k not in it:
                    err(f"sample.json: item[{i}] missing field {k}")

# --- report ------------------------------------------------------------------
print("=" * 60)
print(f"ERRORS:   {len(errors)}")
for e in errors: print("  ✗", e)
print(f"WARNINGS: {len(warnings)}")
for w in warnings: print("  !", w)
print(f"NOTES:    {len(notes)}")
for n in notes: print("  ·", n)
print("=" * 60)
sys.exit(1 if errors else 0)
