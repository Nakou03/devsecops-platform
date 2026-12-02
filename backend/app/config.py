"""Configuration, lue uniquement depuis l'environnement (aucun secret dans le code)."""

from __future__ import annotations

import functools

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DEVSECOPS_", extra="ignore")

    # postgresql+psycopg://utilisateur:motdepasse@hôte:5432/base
    database_url: str
    # Lecture sans jeton : pratique pour une démonstration locale, jamais en production.
    allow_anonymous_read: bool = False
    # Origines autorisées à appeler l'API depuis un navigateur (tableau de bord).
    cors_origins: list[str] = Field(default_factory=list)
    # Un secgate.json de la démo fait environ 1 Mo ; au-delà de cette limite, la
    # requête est refusée avant d'être lue en mémoire.
    max_body_bytes: int = 25 * 1024 * 1024
    max_findings_per_scan: int = 50_000
    enable_docs: bool = False


@functools.cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
