import uuid
from datetime import datetime, timedelta, timezone

from sqlmodel import Session

from app.domains.incidents.models import Incident
from app.domains.incidents.repositories import IncidentRepository


def test_repository_create_get_and_update(session: Session):
    repository = IncidentRepository(session)
    incident = Incident(
        title="DB issue", description="Writes delayed", affected_services=["db"]
    )
    created = repository.create_incident(incident)
    assert created.id == incident.id
    assert repository.get_incident(incident.id).title == "DB issue"
    assert repository.get_incident(uuid.uuid4()) is None
    created.resolved = True
    assert repository.update_incident(created).resolved is True


def test_repository_list_filters_orders_and_paginates(session: Session):
    now = datetime.now(timezone.utc)
    old = Incident(title="old", description="old", created_at=now - timedelta(days=1))
    new_open = Incident(
        id=uuid.UUID(int=2), title="new", description="new", created_at=now
    )
    new_closed = Incident(
        id=uuid.UUID(int=3),
        title="closed",
        description="closed",
        created_at=now,
        resolved=True,
    )
    session.add_all([old, new_open, new_closed])
    session.commit()
    repository = IncidentRepository(session)
    all_items = repository.list_incidents()
    open_items = repository.list_incidents(resolved=False)
    closed_items = repository.list_incidents(resolved=True)
    page = repository.list_incidents(limit=1, offset=1)
    beyond = repository.list_incidents(offset=50)
    assert len(all_items) == 3
    assert repository.count_incidents() == 3
    assert repository.count_incidents(resolved=False) == 2
    assert repository.count_incidents(resolved=True) == 1
    assert all_items[0].id == new_closed.id
    assert [item.id for item in open_items] == [new_open.id, old.id]
    assert [item.id for item in closed_items] == [new_closed.id]
    assert len(page) == 1
    assert beyond == []
