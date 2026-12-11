"""Upload SpecterOps' public BloodHound sample data into the LOCAL dev BloodHound CE (a write to that test instance).

    docker run --rm --network mb2-bloodhound_default -v "$PWD:/w" -w /w \
      -e BH_TOKEN_ID="$(cat secrets/bloodhound_token_id)" -e BH_TOKEN_KEY="$(cat secrets/bloodhound_token_key)" \
      masterblaster2:dev python dev/bloodhound/load_sample.py dev/bloodhound/sample/*.zip
"""
import os
import sys
import time

from masterblaster.sources.bloodhound import BloodHoundClient

URL = os.environ.get("BH_URL", "http://bloodhound:8080")


def main(paths: list[str]) -> None:
    c = BloodHoundClient(URL, os.environ["BH_TOKEN_ID"], os.environ["BH_TOKEN_KEY"])
    print("BloodHound", c.version())
    for path in paths:
        job = c._request("POST", "/api/v2/file-upload/start")["data"]["id"]
        with open(path, "rb") as fh:
            body = fh.read()
        uri = f"/api/v2/file-upload/{job}"
        headers = {**c.signed_headers("POST", uri, body), "Content-Type": "application/zip"}
        resp = c._http.post(f"{c.url}{uri}", content=body, headers=headers)
        resp.raise_for_status()
        c._request("POST", f"/api/v2/file-upload/{job}/end")
        print(f"uploaded {os.path.basename(path)} as job {job}")
    for _ in range(180):                                      # wait until ingestion and analysis are idle
        status = c._request("GET", "/api/v2/datapipe/status").get("data", {}).get("status")
        if status == "idle":
            jobs = c._request("GET", "/api/v2/file-upload?sort_by=-id&limit=5").get("data", [])
            if all(j.get("status") not in (0, 1, 6, 7) for j in jobs):  # running / analyzing states
                print("ingestion complete:", [(j["id"], j.get("status_message")) for j in jobs])
                return
        time.sleep(5)
    print("still ingesting after 15 minutes; check the BloodHound UI")


if __name__ == "__main__":
    main(sys.argv[1:])
