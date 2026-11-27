import uuid
from datetime import datetime

from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, col, select

from app.domains.users.models import User


class UserRepository:
    def __init__(self, session: Session):
        self.session = session

    def get_by_email(self, email: str) -> User | None:
        statement = select(User).where(User.email == email)
        return self.session.exec(statement).first()

    def get_by_id(self, user_id: uuid.UUID) -> User | None:
        return self.session.get(User, user_id)

    def get_by_ids(self, user_ids: list[uuid.UUID]) -> list[User]:
        statement = select(User).where(col(User.id).in_(user_ids))
        return list(self.session.exec(statement).all())

    def read_suspended_at_for_share(self, user_id: uuid.UUID) -> datetime | None:
        """Read `suspended_at` under a row lock, in its own short transaction.

        Used by login/refresh to re-check the suspension AFTER their session was
        committed (SCRUM-81, R17). A plain SELECT is not enough: `suspend()` does
        its UPDATE, its SELECT of sessions and its COMMIT in one transaction, and
        under READ COMMITTED a plain SELECT does not wait for that UPDATE's row
        lock; it reads the last committed version, `suspended_at IS NULL`. So
        this interleaving would leave a live session:

            suspend: UPDATE (uncommitted) -> SELECT sessions (does not see ours)
            us:      COMMIT session -> plain SELECT sees NULL -> returns 200
            suspend: COMMIT

        FOR SHARE conflicts with the UPDATE's lock, so it waits for that COMMIT
        and then re-reads the row. The two possible orders are both closed:
          - suspend first: we wait for its commit, see `suspended_at` and revoke.
          - suspend after: its UPDATE waits until we release the share lock (the
            commit below), and its SELECT of sessions then sees our session and
            revokes it.

        The commit at the end releases the lock; nothing else runs holding it.
        Limit: this ordering is covered by unit tests that mock the interleaving,
        not by an integration test with two real connections.
        """
        statement = (
            select(User.suspended_at)
            .where(col(User.id) == user_id)
            .with_for_update(read=True)
        )
        suspended_at = self.session.exec(statement).first()
        self.session.commit()
        return suspended_at

    def create(self, user: User) -> User:
        self.session.add(user)
        self.session.commit()
        self.session.refresh(user)
        return user

    def create_or_get_by_email(self, user: User) -> User:
        """Create `user`; if a parallel request took the email first, return that account."""
        self.session.add(user)
        try:
            self.session.commit()
        except IntegrityError:
            self.session.rollback()
            existing = self.get_by_email(user.email)
            if existing is None:
                raise
            return existing
        self.session.refresh(user)
        return user

    def update(self, user: User) -> User:
        self.session.add(user)
        self.session.commit()
        self.session.refresh(user)
        return user
