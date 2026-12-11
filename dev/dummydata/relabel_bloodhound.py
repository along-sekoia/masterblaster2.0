"""Relabel SpecterOps' public BloodHound AD sample (PHANTOM.CORP) with a real customer's active endpoint and user
names (from dev/dummydata/roster.json), so the BloodHound graph joins MasterBlaster's machine-derived facts.

Ported from MasterBlaster 1.x data/samples/bh_official (relabel script). Rules (unchanged from 1.x):
- every computer's short name -> a real hostname (most active first);
- only human-shaped users -> real usernames; built-ins (Administrator, Guest, krbtgt*) and service / gMSA accounts
  (trailing $) keep their names, so technique-specific names stay meaningful;
- the domain PHANTOM.CORP -> the customer's domain (dotted and DC=,DC= forms); relabelled users get the UPN the SIEM
  saw for them (hybrid AD: UPN suffix = e-mail domain), so BloodHound users link to the same people;
- SIDs, object ids and every relationship are untouched, so the attack graph stays self-consistent;
- whole-token text substitution over the raw JSON (a name in an SPN or description is relabelled too).

    python dev/dummydata/relabel_bloodhound.py --customer "<customer>" [--domain CORP.LOCAL]
Writes dev/dummydata/out/<customer>_ad_relabeled.zip (git-ignored) and the name mapping next to it.
"""
from __future__ import annotations

import argparse
import io
import json
import re
import zipfile
from pathlib import Path

HERE = Path(__file__).parent
SAMPLE = HERE.parent / "bloodhound" / "sample" / "ad_sampledata.zip"
ROSTER = HERE / "roster.json"
OUT = HERE / "out"
OLD_DOMAIN = "PHANTOM.CORP"
OLD_NETBIOS = "PHANTOM"
BUILTIN_USERS = {"administrator", "guest"}


def is_builtin_or_service(sam: str) -> bool:
    s = sam.strip().lower()
    return s.endswith("$") or s.startswith("krbtgt") or s in BUILTIN_USERS


def customer_domain(customer: dict) -> str:
    """The customer's AD domain as its own telemetry shows it: FQDN suffix of its hosts, else NETBIOS.LOCAL."""
    suffixes: dict[str, int] = {}
    for e in customer["endpoints"]:
        for f in e.get("fqdn", []):
            if "." in f:
                suffix = f.split(".", 1)[1].upper()
                suffixes[suffix] = suffixes.get(suffix, 0) + 1
    if suffixes:
        return max(suffixes, key=suffixes.get)
    if customer.get("ad_domains"):
        return f"{customer['ad_domains'][0]}.LOCAL"
    return re.sub(r"[^A-Z0-9]", "", customer["name"].upper())[:15] + ".LOCAL"


ENTRA_SAMPLE = HERE.parent / "bloodhound" / "sample" / "entra_sampledata.zip"
ENTRA_DOMAINS = ("phantomcorp.onmicrosoft.com", "phantomresearch.com")


def relabel_entra(customer: dict) -> None:
    """The AzureHound sample: up to 100 users take real UPNs and names from the roster (most active first), the rest
    keep their role-named test accounts on the customer's e-mail domain. Object ids and every relationship stay."""
    upns = [u["upn"][0] for u in customer["users"] if u.get("upn")]
    if not upns:
        raise SystemExit(f"{customer['name']} has no UPNs in the roster")
    mail_domain = upns[0].split("@", 1)[1]
    with zipfile.ZipFile(ENTRA_SAMPLE) as z:
        name = z.namelist()[0]
        doc = json.loads(z.read(name).decode("utf-8-sig"))
    mapping = {}
    users = [i["data"] for i in doc["data"] if i.get("kind") == "AZUser" and i["data"].get("userPrincipalName")]
    for data, upn in zip(users, upns[:100], strict=False):
        mapping[data["userPrincipalName"]] = upn
        local = upn.split("@", 1)[0]
        data["displayName"] = " ".join(p.capitalize() for p in re.split(r"[._]", local) if p)
        data["mail"] = upn
    text = json.dumps(doc)
    for old, new in sorted(mapping.items(), key=lambda p: len(p[0]), reverse=True):
        text = text.replace(f'"{old}"', f'"{new}"').replace(f'"{old.lower()}"', f'"{new}"')
    for d in ENTRA_DOMAINS:
        text = re.sub(re.escape(d), mail_domain, text, flags=re.I)
    assert not any(d in text.lower() for d in ENTRA_DOMAINS)
    json.loads(text)
    out_zip = io.BytesIO()
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, text)
    OUT.mkdir(exist_ok=True)
    slug = re.sub(r"[^a-z0-9]+", "_", customer["name"].lower()).strip("_")
    (OUT / f"{slug}_entra_relabeled.zip").write_bytes(out_zip.getvalue())
    (OUT / f"{slug}_entra_mapping.json").write_text(json.dumps(
        {"customer": customer["name"], "users": mapping, "mail_domain": mail_domain}, indent=1), encoding="utf-8")
    print(f"{customer['name']}: {len(mapping)} Entra users relabelled, other accounts moved to {mail_domain}; "
          f"wrote out/{slug}_entra_relabeled.zip")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--customer", required=True, help="customer name in roster.json (prefix match, case-insensitive)")
    ap.add_argument("--domain", help="override the target AD domain (e.g. CORP.LOCAL)")
    ap.add_argument("--entra", action="store_true", help="relabel the Entra (AzureHound) sample instead")
    args = ap.parse_args()

    roster = json.loads(ROSTER.read_text(encoding="utf-8"))
    matches = [c for c in roster["customers"] if c["name"].lower().startswith(args.customer.lower())]
    if len(matches) != 1:
        raise SystemExit(f"--customer must match exactly one of {[c['name'] for c in roster['customers']]}")
    customer = matches[0]
    if args.entra:
        relabel_entra(customer)
        return
    new_domain = (args.domain or customer_domain(customer)).upper()
    new_dn = ",".join(f"DC={p}" for p in new_domain.split("."))

    files = {}
    with zipfile.ZipFile(SAMPLE) as z:
        for info in z.infolist():
            files[info.filename] = z.read(info).decode("utf-8-sig")
    comp_file = next(n for n in files if n.endswith("_computers.json"))
    user_file = next(n for n in files if n.endswith("_users.json"))
    computers = json.loads(files[comp_file])["data"]
    users = json.loads(files[user_file])["data"]

    old_hosts = [c["Properties"]["samaccountname"].rstrip("$") for c in computers
                 if c["Properties"].get("samaccountname")]
    sams = [u["Properties"].get("samaccountname") for u in users]
    old_users = [s for s in sams if s and not is_builtin_or_service(s)]
    real_hosts = [e["name"] for e in customer["endpoints"] if not re.fullmatch(r"[\d.]+", e["name"])]
    real_users = [u["sam"] for u in customer["users"] if not is_builtin_or_service(u["sam"])]
    if len(real_hosts) < len(old_hosts) or len(real_users) < len(old_users):
        raise SystemExit(f"{customer['name']} has {len(real_hosts)} endpoints / {len(real_users)} users; the sample "
                         f"needs {len(old_hosts)} / {len(old_users)}. Pick a busier customer or a longer --days.")
    host_map = dict(zip(old_hosts, real_hosts[:len(old_hosts)], strict=True))
    user_map = dict(zip(old_users, real_users[:len(old_users)], strict=True))
    upns = {u["sam"].lower(): u["upn"][0] for u in customer["users"] if u.get("upn")}

    replacements: list[tuple[str, str]] = []
    for old, new in host_map.items():
        replacements += [(old, new.upper()), (old.lower(), new.lower())]
    for old, new in user_map.items():
        replacements += [(old, new), (old.upper(), new.upper()), (old.lower(), new.lower())]
    replacements.sort(key=lambda p: len(p[0]), reverse=True)        # longest first: no partial-token clashes

    out_zip = io.BytesIO()
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            for old, new in replacements:
                text = re.sub(rf"\b{re.escape(old)}\b", new, text)
            text = text.replace("DC=PHANTOM,DC=CORP", new_dn)
            for old, new in ((OLD_DOMAIN, new_domain), (OLD_NETBIOS, new_domain.split(".")[0])):
                for o, n in ((old, new), (old.lower(), new.lower()), (old.title(), new.title())):
                    text = re.sub(rf"\b{re.escape(o)}\b", n, text)   # SPNs use lower case, DNs the NetBIOS name
            assert not re.search(OLD_NETBIOS, text, re.I), f"{name}: old domain leaked"
            doc = json.loads(text)                                   # still valid JSON
            if name == user_file:          # hybrid AD: the UPN suffix is the e-mail domain the SIEM sees
                for u in doc["data"]:
                    sam = (u["Properties"].get("samaccountname") or "").lower()
                    if sam in upns:
                        u["Properties"]["userprincipalname"] = upns[sam].upper()
                text = json.dumps(doc)
            z.writestr(name, text)
    OUT.mkdir(exist_ok=True)
    slug = re.sub(r"[^a-z0-9]+", "_", customer["name"].lower()).strip("_")
    (OUT / f"{slug}_ad_relabeled.zip").write_bytes(out_zip.getvalue())
    (OUT / f"{slug}_mapping.json").write_text(json.dumps(
        {"customer": customer["name"], "community_uuid": customer["community_uuid"], "domain": new_domain,
         "hosts": host_map, "users": user_map}, indent=1), encoding="utf-8")
    print(f"{customer['name']}: {len(host_map)} computers and {len(user_map)} users relabelled, domain "
          f"{OLD_DOMAIN} -> {new_domain}; wrote out/{slug}_ad_relabeled.zip and out/{slug}_mapping.json")


if __name__ == "__main__":
    main()
