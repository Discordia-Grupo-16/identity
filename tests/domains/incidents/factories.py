from app.domains.incidents.schemas import CreateIncidentRequest


def make_request(**overrides) -> CreateIncidentRequest:
    values = {
        "title": "API latency",
        "description": "Elevated response times",
        "affected_services": ["identity", "community"],
        "type": "degraded",
    } | overrides
    return CreateIncidentRequest(**values)
