import uuid

from app.domains.incidents.models import Incident


class IncidentRepository:
    def __init__(self, session):
        self.session = session

    def create_incident(self, incident: Incident):
        self.session.add(incident)
        self.session.commit()
        self.session.refresh(incident)
        return incident

    def get_incident(self, incident_id: uuid.UUID):
        return self.session.get(Incident, incident_id)

    def count_incidents(self, resolved: bool | None = None) -> int:
        query = self.session.query(Incident)
        if resolved is not None:
            query = query.filter(Incident.resolved == resolved)
        return query.count()

    def list_incidents(
        self,
        limit: int = 20,
        offset: int = 0,
        resolved: bool | None = None,
    ) -> list[Incident]:
        query = self.session.query(Incident)

        if resolved is not None:
            query = query.filter(Incident.resolved == resolved)

        return (
            query.order_by(Incident.created_at.desc(), Incident.id.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )

    def update_incident(self, incident):
        self.session.commit()
        self.session.refresh(incident)
        return incident
