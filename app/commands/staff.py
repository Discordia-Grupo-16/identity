import argparse
import os
import sys

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError
from sqlmodel import Session

from app.core.database import engine
from app.core.security import get_password_hash
from app.domains.users.models import User
from app.domains.users.repositories import UserRepository
from app.domains.users.schemas import RegisterUserRequest

STAFF_ROLE = "staff"


class MissingPasswordError(Exception):
    """The user has to be created but no password was provided."""


def _normalize_email(email: str) -> str:
    # Same normalization as register and login, otherwise the lookup would miss.
    return email.lower().strip()


def grant_staff(session: Session, email: str) -> str:
    """Promote an existing user to staff. Raises LookupError if the email is unknown."""
    repository = UserRepository(session)
    normalized_email = _normalize_email(email)
    user = repository.get_by_email(normalized_email)
    if user is None:
        raise LookupError(f"No existe ningún usuario con el email {normalized_email}.")

    if user.role == STAFF_ROLE:
        return f"{normalized_email} ya era staff."

    user.role = STAFF_ROLE
    repository.update(user)
    return f"{normalized_email} promovido a staff."


def create_staff(session: Session, email: str, name: str, password: str | None) -> str:
    """Create a staff user, or promote the existing one without touching it.

    The password is only needed when the user does not exist yet. Raises
    MissingPasswordError if it is needed and empty, and pydantic.ValidationError
    if name, email or password are invalid.
    """
    repository = UserRepository(session)
    normalized_email = _normalize_email(email)

    if repository.get_by_email(normalized_email) is not None:
        message = grant_staff(session, normalized_email)
        return f"{message} La contraseña y el nombre no se modificaron."

    if not password:
        raise MissingPasswordError("Falta la variable de entorno STAFF_PASSWORD.")

    # Reuse the register validation so the password policy lives in one place.
    request = RegisterUserRequest(name=name, email=normalized_email, password=password)
    repository.create(
        User(
            email=str(request.email).lower().strip(),
            name=request.name,
            hashed_password=get_password_hash(request.password),
            role=STAFF_ROLE,
        )
    )
    return f"{normalized_email} creado como staff."


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.commands.staff",
        description="Manage the staff role from outside the API.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    grant = subparsers.add_parser("grant", help="Promote an existing user to staff.")
    grant.add_argument("--email", required=True)

    create = subparsers.add_parser(
        "create",
        help="Create a staff user (password read from STAFF_PASSWORD).",
    )
    create.add_argument("--email", required=True)
    create.add_argument("--name", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    try:
        with Session(engine) as session:
            if args.command == "grant":
                message = grant_staff(session, args.email)
            else:
                # Read from the environment, never from argv, so it stays out of shell history.
                password = os.environ.get("STAFF_PASSWORD")
                message = create_staff(session, args.email, args.name, password)
    except (LookupError, MissingPasswordError) as exc:
        print(exc, file=sys.stderr)
        return 1
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
            for error in exc.errors()
        )
        print(f"Datos inválidos: {details}", file=sys.stderr)
        return 1
    except SQLAlchemyError as exc:
        # str(exc) carries the SQL and its parameters (a password hash on INSERT): print the
        # driver message only.
        print(
            f"Error de base de datos: {getattr(exc, 'orig', None) or exc}",
            file=sys.stderr,
        )
        return 1

    print(message)
    print("El rol se aplica en el próximo login.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
