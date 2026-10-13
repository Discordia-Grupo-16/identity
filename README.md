# Identity Service

Microservicio de identidad y autenticación.

## Requisitos

- Docker y Docker Compose

## Configuración

Crear el archivo de variables de entorno a partir del ejemplo:

### Integración con Cloudinary
Para el manejo de imágenes de perfil (avatares), el servicio requiere las credenciales de Cloudinary. Estas no deben versionarse. En la nube, los secretos se inyectan a través del proveedor (según ADR-0007).

| Variable | Descripción | Obligatorio |
|---|---|---|
| `CLOUDINARY_CLOUD_NAME` | Nombre del entorno (cloud) asignado en Cloudinary | Sí |
| `CLOUDINARY_API_KEY` | Clave pública de la API de Cloudinary | Sí |
| `CLOUDINARY_API_SECRET` | Secreto de la API de Cloudinary | Sí |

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

## Setup local de desarrollo (opcional para linter y tests)

Para correr linters y herramientas de desarrollo en local:

```bash
python -m venv .venv
source .venv/bin/activate  # En Linux/Mac (en Windows: .venv\Scripts\activate)
pip install -r requirements.txt -r requirements-dev.txt
```

## Linter

Ejecutar el chequeo de código y formato en local:

```bash
ruff check .
ruff format --check .
```

Para corregir automáticamente:

```bash
ruff check --fix .
ruff format .
```
