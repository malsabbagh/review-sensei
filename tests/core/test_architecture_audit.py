import json
from pathlib import Path

import pytest

from review_sensei.architecture_audit.contract import (
    digest,
    finding,
    parse,
    report,
    validate_request,
)
from review_sensei.schemas import validate_public_document

FIXTURES=Path(__file__).resolve().parents[1]/"fixtures/architecture/v1"

def fixture(name):
    return json.loads((FIXTURES/(name+".json")).read_bytes())

@pytest.mark.parametrize("case",["absent","before","expiry","clean","drift","boundary","partial","renamed"])
def test_exchange(case):
    q=fixture(case+".request")
    validate_request(q,q["baseline_digest"])
    r=fixture(case+".report")
    validate_public_document(r,"architecture-report-v1")
    assert report(q,r["inventory_digest"],r["coverage"],r["findings"])==r
    for f in r["findings"]:
        rule=next(x for x in q["baseline"]["rules"] if x["rule_id"]==f["rule_id"])
        assert f==finding(q,rule,f)

def test_reject_invalid_authority():
    q=fixture("drift.request")
    with pytest.raises(ValueError):
        validate_request(q,None)
    with pytest.raises(ValueError):
        parse('{"a":1,"a":2}')
    for patch in ({"schema":"architecture-request/v2"},{"pr":1},{"evaluated_at":"2026-02-30T00:00:00Z"}):
        with pytest.raises(ValueError):
            validate_request({**q,**patch},q["baseline_digest"])
    for bad in ("duplicate","scope","approval","doc"):
        q=fixture("before.request")
        b=q["baseline"]
        if bad=="duplicate":b["rules"]*=2
        if bad=="scope":b["exceptions"][0]["path"]="different.py"
        if bad=="approval":b["approved_by"]=" "
        if bad=="doc":b["rules"][0]["document"]["path"]="../not-approved"
        q["baseline_digest"]=digest(b)
        with pytest.raises(ValueError):
            validate_request(q,q["baseline_digest"])
