# Identity Service

Microservicio de identidad y autenticación.

## Requisitos

- Docker y Docker Compose

## Configuración

Crear el archivo de variables de entorno a partir del ejemplo:

```bash
cp .env.example .env
```

## Ejecución

Levantar la base de datos y la aplicación:

```bash
docker compose up --build
```

La API quedará disponible en `http://localhost:8001`.
La documentación interactiva se encuentra en `http://localhost:8001/docs`.

Para correr en segundo plano:

```bash
docker compose up -d
```

## Migraciones

Aplicar las migraciones a la base de datos:

```bash
docker compose run --rm identity-service alembic upgrade head
```

Crear una nueva migración:

```bash
docker compose run --rm identity-service alembic revision --autogenerate -m "descripcion"
```

## Tests

Ejecutar la suite de pruebas:

```bash
docker compose run --rm identity-service pytest tests/ -v
```

## Linter

Ejecutar el chequeo de código:

```bash
docker compose run --rm identity-service ruff check .
```
