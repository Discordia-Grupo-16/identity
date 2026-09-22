## What this changes

<!-- One paragraph. What does the reviewer get that they did not have before? -->

## Backlog reference

<!--
Required: the assignment asks every pull request to reference the story or task
that originated it. One PR, one logical change.
-->

Closes: SCRUM-XXX / INF-XX

## How it was verified

- [ ] Linter passes (`ruff check .` and `ruff format --check .`)
- [ ] Tests pass and coverage stays at or above 70%
- [ ] Exercised locally with Docker Compose

<!-- Commands or requests you ran, and what you saw. -->

## Checklist

- [ ] No secret, credential or token was added to the code or to the history
- [ ] New environment variables are documented in `.env.example`
- [ ] If changing schema, Alembic migration chains cleanly with the latest in develop
- [ ] Architectural decisions are recorded in `docs/adr/`
