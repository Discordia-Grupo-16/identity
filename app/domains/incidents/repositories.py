import uuid

from sqlalchemy import func
from sqlmodel import Session, col, select

from app.domains.incidents.models import Incident


class IncidentRepository:
    def __init__(self, session: Session):
        self.session = session

    def create_incident(self, incident: Incident):
        self.session.add(incident)
        self.session.commit()
        self.session.refresh(incident)
        return incident

    def get_incident(self, incident_id: uuid.UUID):
        return self.session.get(Incident, incident_id)

    def count_incidents(self, resolved: bool | None = None) -> int:
        statement = select(func.count()).select_from(Incident)
        if resolved is not None:
            statement = statement.where(col(Incident.resolved) == resolved)
        return int(self.session.exec(statement).one())

    def list_incidents(
        self,
        limit: int = 20,
        offset: int = 0,
        resolved: bool | None = None,
    ) -> list[Incident]:
        statement = select(Incident)
        if resolved is not None:
            statement = statement.where(col(Incident.resolved) == resolved)
        statement = (
            statement.order_by(
                col(Incident.created_at).desc(), col(Incident.id).desc()
            )
            .offset(offset)
            .limit(limit)
        )
        return list(self.session.exec(statement).all())

    def update_incident(self, incident):
        self.session.commit()
        self.session.refresh(incident)
        return incident
