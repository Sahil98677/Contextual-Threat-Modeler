import json

from jsonschema import validate

from ..compliance import compliance_summary
from ..scanner_validation import summarize_findings
from .remediation import build_remediation_plan
from .schemas import CTM_REPORT_SCHEMA


def render_json(results, trend=None, ingestion=None, workflows=None) -> str:
    results = list(results)
    payload = {
        "report": {
            "product": "Contextual Threat Modeler",
            "report_type": "security_decision",
            "finding_count": len(results),
            "summary": summarize_findings(results),
        },
        "findings": [finding.to_dict() for finding in results],
        "remediation_plan": build_remediation_plan(results),
        "compliance": compliance_summary(results),
    }
    if trend is not None:
        payload["trend"] = trend
    if ingestion is not None:
        payload["ingestion"] = ingestion
    if workflows is not None:
        payload["workflows"] = workflows
    validate(instance=payload, schema=CTM_REPORT_SCHEMA)
    return json.dumps(payload, indent=2, sort_keys=True)
