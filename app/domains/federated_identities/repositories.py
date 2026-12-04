import uuid

from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from app.domains.federated_identities.models import FederatedIdentity


class FederatedIdentityRepository:
    def __init__(self, session: Session):
        self.session = session

    def get(self, provider: str, subject: str) -> FederatedIdentity | None:
        statement = select(FederatedIdentity).where(
            FederatedIdentity.provider == provider,
            FederatedIdentity.subject == subject,
        )
        return self.session.exec(statement).first()

    def link(
        self, provider: str, subject: str, user_id: uuid.UUID
    ) -> FederatedIdentity:
        """Link `subject` to `user_id`. If a parallel request linked it first, return that one."""
        identity = FederatedIdentity(
            provider=provider, subject=subject, user_id=user_id
        )
        self.session.add(identity)
        try:
            self.session.commit()
        except IntegrityError:
            self.session.rollback()
            existing = self.get(provider, subject)
            if existing is None:
                raise
            return existing
        self.session.refresh(identity)
        return identity
