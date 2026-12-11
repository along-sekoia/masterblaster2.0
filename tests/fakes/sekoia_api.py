"""A small stateful fake of the Sekoia endpoints the connector uses (httpx.MockTransport). No network.

Models: a parent community with sub-communities, one entity per community (except ones listed in ``no_entity``),
formats, intakes with keys, the HTTP intake (/jsons), search jobs, and the parse endpoint.
"""
from __future__ import annotations

import itertools
import json
import re
import uuid

import httpx

API = "https://api.sekoia.test"
INTAKE = "https://intake.sekoia.test"


class FakeSekoia:
    def __init__(self, parent="parent-0", subs=("comm-a", "comm-b"), no_entity=()):
        self.parent = parent
        self.communities = {parent: "Parent MSP"} | {s: f"Customer {s}" for s in subs}
        self.subs = list(subs)
        self.entities = {c: f"entity-{c}" for c in self.communities if c not in no_entity}
        self.formats: dict[str, dict] = {}
        self.smart: dict[str, list] = {}
        self.intakes: dict[str, dict] = {}
        self.events: list[tuple[str, dict]] = []     # (community, parsed event)
        self.jobs: dict[str, dict] = {}
        self.requests: list[tuple[str, str]] = []
        self._ids = itertools.count(1)
        self.transport = httpx.MockTransport(self.handle)

    # helpers -------------------------------------------------------------------------------------------------
    def seed_format(self, community: str, taxonomy_names: list[str]) -> str:
        fid = str(uuid.uuid4())
        self.formats[fid] = {"uuid": fid, "name": "MasterBlaster Context", "community_uuid": community,
                             "taxonomy": [{"name": n, "type": "keyword"} for n in taxonomy_names]}
        return fid

    @staticmethod
    def _page(items):
        return httpx.Response(200, json={"items": items, "total": len(items)})

    # router ----------------------------------------------------------------------------------------------------
    def handle(self, req: httpx.Request) -> httpx.Response:
        url, path, m = str(req.url), req.url.path, req.method
        self.requests.append((m, path))
        q = dict(req.url.params)
        body = json.loads(req.content) if req.content else None

        if url.startswith(INTAKE):
            key = req.headers.get("X-SEKOIAIO-INTAKE-KEY")
            intake = next((i for i in self.intakes.values() if i["intake_key"] == key), None)
            if intake is None:
                return httpx.Response(401, json={"message": "bad intake key"})
            ids = []
            for raw in body:
                ev = json.loads(raw)
                assert "timestamp" in ev, "connector must copy @timestamp to timestamp for Sekoia"
                self.events.append((intake["community_uuid"], ev))
                ids.append(f"ev-{next(self._ids)}")
            return httpx.Response(200, json={"event_ids": ids})

        if m == "GET" and path == "/v1/communities":
            return self._page([{"uuid": self.parent, "name": self.communities[self.parent]}])
        if m == "GET" and (mt := re.fullmatch(r"/v1/communities/([^/]+)", path)) and mt.group(1) in self.communities:
            return httpx.Response(200, json={"uuid": mt.group(1), "name": self.communities[mt.group(1)]})
        if m == "GET" and (mt := re.fullmatch(r"/v1/communities/([^/]+)/sub-communities", path)):
            subs = self.subs if mt.group(1) == self.parent else []
            return self._page([{"uuid": s, "name": self.communities[s]} for s in subs])

        if path == "/v1/ingest/formats/" and m == "GET":
            cu = q.get("match[community_uuid]")
            return self._page([f for f in self.formats.values() if f["community_uuid"] == cu])
        if path == "/v1/ingest/formats/" and m == "POST":
            fid = str(uuid.uuid4())
            self.formats[fid] = {"uuid": fid, **body}
            return httpx.Response(200, json=self.formats[fid])
        if mt := re.fullmatch(r"/v1/ingest/formats/([^/]+)/smart-descriptions", path):
            self.smart[mt.group(1)] = body["content"]
            return httpx.Response(200, json={})
        if mt := re.fullmatch(r"/v1/ingest/formats/([^/]+)/", path):
            fid = mt.group(1)
            if m == "PUT":
                self.formats[fid].update(body)
            return httpx.Response(200, json=self.formats[fid])
        if path == "/v1/ingest/formats/parse":
            return httpx.Response(200, json={"output": {"parsed": True, "fields": sorted(body["parser"]["stages"])}})

        if path == "/v1/sic/conf/entities":
            cu = q.get("match[community_uuid]")
            return self._page([{"uuid": self.entities[cu]}] if cu in self.entities else [])
        if path == "/v1/sic/conf/intakes" and m == "GET":
            cu, name = q.get("match[community_uuid]"), q.get("match[name]")
            return self._page([i for i in self.intakes.values()
                               if i["community_uuid"] == cu and (not name or i["name"] == name)])
        if path == "/v1/sic/conf/intakes" and m == "POST":
            if not body.get("entity_uuid"):
                return httpx.Response(400, json={"message": "entity_uuid required"})
            iid = str(uuid.uuid4())
            self.intakes[iid] = {"uuid": iid, **body, "intake_key": f"key-{iid[:8]}"}
            return httpx.Response(200, json=self.intakes[iid])
        if mt := re.fullmatch(r"/v1/sic/conf/intakes/([^/]+)", path):
            return httpx.Response(200, json=self.intakes[mt.group(1)])

        if path == "/v1/sic/conf/events/search/jobs" and m == "POST":
            jid = str(uuid.uuid4())
            snap = re.search(r'snapshot_id:"([^"]+)"', body["term"]).group(1)
            cus = set(body.get("community_uuids") or [])
            total = sum(1 for cu, ev in self.events
                        if cu in cus and ev.get("masterblaster", {}).get("context", {}).get("snapshot_id") == snap)
            self.jobs[jid] = {"uuid": jid, "status": 2, "total": total}
            return httpx.Response(200, json={"uuid": jid})
        if mt := re.fullmatch(r"/v1/sic/conf/events/search/jobs/([^/]+)", path):
            return httpx.Response(200, json=self.jobs[mt.group(1)])

        return httpx.Response(404, json={"message": f"fake: no route for {m} {path}"})
