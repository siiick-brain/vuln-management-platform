"""Operator commands. `python -m app.cli create-user NAME ROLE` bootstraps a demo user."""

import argparse
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.auth import issue_key
from app.db import get_engine
from app.enums import Role
from app.models import User


def create_user(session: Session, name: str, role: Role) -> str:
    """Create a user with one key of the same role and return the plaintext key."""
    if session.scalars(select(User.id).where(User.name == name)).first():
        raise SystemExit(f"user {name!r} already exists")
    user = User(name=name, role=role)
    session.add(user)
    session.flush()
    row, key = issue_key(session, user, role)
    # No API principal exists here; the actor is the operator with database access.
    audit(session, "user.create", "user", user.id, role=role.value, via="cli")
    audit(session, "api_key.create", "api_key", row.id, owner_id=user.id, via="cli")
    session.commit()
    return key


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    cu = sub.add_parser("create-user", help="create a user and print its API key once")
    cu.add_argument("name")
    cu.add_argument("role", choices=[r.value for r in Role])
    args = parser.parse_args(argv)
    with Session(get_engine()) as session:
        key = create_user(session, args.name, Role(args.role))
    sys.stdout.write(key + "\n")
    sys.stderr.write("Store this key now. It is not shown again and only its hash is kept.\n")


if __name__ == "__main__":
    main()
