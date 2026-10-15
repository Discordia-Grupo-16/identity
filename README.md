# Identity Service

Microservicio de identidad y autenticación.

## Requisitos

- Docker y Docker Compose

## Configuración

Crear el archivo de variables de entorno a partir del ejemplo:

```bash
cp .env.example .env
```

### Integración con Cloudinary
Para el manejo de imágenes de perfil (avatares), el servicio requiere las credenciales de Cloudinary. Estas no deben versionarse. En la nube, los secretos se inyectan a través del proveedor (según ADR-0007).

| Variable | Descripción | Obligatorio |
|---|---|---|
| `CLOUDINARY_CLOUD_NAME` | Nombre del entorno (cloud) asignado en Cloudinary | Sí |
| `CLOUDINARY_API_KEY` | Clave pública de la API de Cloudinary | Sí |
| `CLOUDINARY_API_SECRET` | Secreto de la API de Cloudinary | Sí |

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

## Dar el rol de staff

El rol `staff` no se otorga por la API: se da con un comando de administración que corre contra la base.

La base tiene que estar migrada antes de correr cualquiera de los dos comandos:

```bash
docker compose run --rm identity-service alembic upgrade head
```

Promover a un usuario existente:

```bash
docker compose run --rm identity-service python -m app.commands.staff grant --email ana@ejemplo.com
```

Crear un usuario staff (la contraseña sale de `STAFF_PASSWORD`, nunca de un argumento, para que no quede en el historial de la shell):

Primero definí la variable en tu shell sin escribir la contraseña en la línea de comandos, por ejemplo en bash con `read -s STAFF_PASSWORD && export STAFF_PASSWORD`. Después `-e STAFF_PASSWORD` (sin valor) le pasa al contenedor el valor que tiene tu shell:

```bash
read -s STAFF_PASSWORD && export STAFF_PASSWORD
```

En PowerShell 7 el equivalente es:

```powershell
$env:STAFF_PASSWORD = Read-Host -MaskInput "STAFF_PASSWORD"
```

Y con la variable ya definida, en cualquiera de las dos shells:

```bash
docker compose run --rm -e STAFF_PASSWORD identity-service \
  python -m app.commands.staff create --email staff@discordia.dev --name "Staff"
```

Los dos comandos son idempotentes. Si el email no existe (`grant`) o la contraseña no cumple la política (`create`), salen con código 1; lo mismo si falla la conexión con la base ("Error de base de datos: ..."). Si el usuario del `create` ya existe, se lo promueve sin cambiarle la contraseña ni el nombre, y en ese caso `STAFF_PASSWORD` no hace falta. El rol se aplica en el próximo login: los tokens ya emitidos conservan el rol anterior.

### En la nube

En la nube se corre el mismo comando como tarea única (one-off) sobre la imagen de `identity`, con las variables de conexión a la base y `STAFF_PASSWORD` tomadas del gestor de secretos del proveedor (ADR-0007, en `discordia-docs`): la contraseña no se escribe en la línea de comandos ni queda en el repo. Los pasos concretos se agregan con INF-21.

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
