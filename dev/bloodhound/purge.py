"""Delete all graph data (and ingest / data-quality history) from the LOCAL dev BloodHound CE. Users, API tokens and
settings stay. Local test instance only: refuses any URL that is not the dev compose service or loopback.

    docker run --rm --network mb2-bloodhound_default -v "$PWD:/w" -w /w \
      -e BH_TOKEN_ID="$(cat secrets/bloodhound_token_id)" -e BH_TOKEN_KEY="$(cat secrets/bloodhound_token_key)" \
      masterblaster2:dev python dev/bloodhound/purge.py
"""
import json
import os
import time
from urllib.parse import urlparse

from masterblaster.sources.bloodhound import BloodHoundClient

URL = os.environ.get("BH_URL", "http://bloodhound:8080")
LOCAL_HOSTS = {"bloodhound", "localhost", "127.0.0.1"}


def main() -> None:
    if urlparse(URL).hostname not in LOCAL_HOSTS:
        raise SystemExit(f"refusing to purge {URL}: not the local dev instance")
    c = BloodHoundClient(URL, os.environ["BH_TOKEN_ID"], os.environ["BH_TOKEN_KEY"])
    print("BloodHound", c.version())
    c._request("POST", "/api/v2/clear-database", json.dumps({
        "deleteCollectedGraphData": True, "deleteFileIngestHistory": True, "deleteDataQualityHistory": True,
        "deleteAssetGroupSelectors": []}).encode())
    # the purge runs asynchronously: wait until the graph is empty (BloodHound keeps one internal MigrationData node)
    # and the pipeline is idle, or an upload started right after would be cancelled by it
    for _ in range(120):
        status = c._request("GET", "/api/v2/datapipe/status").get("data", {}).get("status")
        left = [n for n in c.cypher("MATCH (n) RETURN n LIMIT 5")["nodes"].values()
                if "MigrationData" not in (n.get("kinds") or [])]
        if status == "idle" and not left:
            print("purged")
            return
        time.sleep(5)
    raise SystemExit("purge still running after 10 minutes")


if __name__ == "__main__":
    main()
