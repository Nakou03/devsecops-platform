"""Administration des projets et des jetons (en ligne de commande, jamais par l'API).

    devsecops-admin create-token --scope ingest --project Nakou03/devsecops-demo-app --label ci
    devsecops-admin create-token --scope read --label dashboard
    devsecops-admin list-tokens
    devsecops-admin revoke-token 3

Le jeton n'est affiché qu'une fois, à sa création : seule son empreinte est stockée.
"""

from __future__ import annotations

import argparse
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_engine
from .models import ApiToken, Project, Scope, utcnow
from .security import hash_token, new_token


def _project(session: Session, name: str, default_ref: str | None) -> Project:
    project = session.scalar(select(Project).where(Project.name == name))
    if project is None:
        project = Project(name=name, default_ref=default_ref or "refs/heads/main")
        session.add(project)
        session.flush()
    elif default_ref:
        project.default_ref = default_ref
    return project


def create_token(session: Session, scope: Scope, label: str, project: str | None, default_ref: str | None):
    if scope is Scope.INGEST and not project:
        raise SystemExit("un jeton ingest doit être lié à un projet (--project)")
    if scope is Scope.READ and project:
        raise SystemExit("un jeton read donne accès à tous les projets : ne pas préciser --project")
    token = new_token()
    row = ApiToken(label=label, token_sha256=hash_token(token), scope=scope.value)
    if project:
        row.project_id = _project(session, project, default_ref).id
    session.add(row)
    session.commit()
    return row, token


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="devsecops-admin", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("create-token")
    c.add_argument("--scope", type=Scope, choices=list(Scope), required=True)
    c.add_argument("--label", required=True)
    c.add_argument("--project", help="nom du dépôt, ex. propriétaire/dépôt (jeton ingest)")
    c.add_argument("--default-ref", help="branche de référence du projet (refs/heads/main)")
    sub.add_parser("list-tokens")
    r = sub.add_parser("revoke-token")
    r.add_argument("token_id", type=int)
    args = p.parse_args(argv)

    with Session(get_engine()) as session:
        if args.command == "create-token":
            row, token = create_token(session, args.scope, args.label, args.project, args.default_ref)
            print(f"jeton n°{row.id} ({row.scope}) créé. Il ne sera plus affiché :", file=sys.stderr)
            print(token)
        elif args.command == "list-tokens":
            for t in session.scalars(select(ApiToken).order_by(ApiToken.id)):
                state = "révoqué" if t.revoked_at else "actif"
                target = t.project.name if t.project else "tous les projets"
                used = t.last_used_at.isoformat(timespec="seconds") if t.last_used_at else "jamais"
                print(f"{t.id}\t{t.scope}\t{state}\t{target}\t{t.label}\tdernière utilisation : {used}")
        else:
            token = session.get(ApiToken, args.token_id)
            if token is None:
                print(f"jeton {args.token_id} introuvable", file=sys.stderr)
                return 1
            token.revoked_at = token.revoked_at or utcnow()
            session.commit()
            print(f"jeton {token.id} révoqué")
    return 0


if __name__ == "__main__":
    sys.exit(main())
