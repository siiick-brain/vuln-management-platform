"""Create the demo users and one API key each; print them as JSON on stdout.

Runs inside the api container (docker compose exec api python /srv/demo/seed.py).
Keys exist only in this output and in the caller's memory; the database keeps the
peppered hash. A run suffix keeps repeated demos from colliding on user names.
"""

import json
import secrets
import sys

from sqlalchemy.orm import Session

from app.audit import audit
from app.auth import issue_key
from app.db import get_engine
from app.enums import Role
from app.models import User

USERS = {"admin": Role.admin, "owner": Role.analyst, "reviewer": Role.analyst}


def main() -> int:
    run = secrets.token_hex(3)
    out: dict[str, object] = {"run": run}
    with Session(get_engine()) as session:
        for label, role in USERS.items():
            user = User(name=f"demo-{label}-{run}", role=role)
            session.add(user)
            session.flush()
            row, key = issue_key(session, user, role)
            audit(session, "api_key.issue", "api_key", row.id, user_id=user.id, source="demo_seed")
            out[label] = {"user_id": str(user.id), "name": user.name, "key": key}
        session.commit()
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
