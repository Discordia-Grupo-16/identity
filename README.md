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

### Email (recupero de contraseña)

`POST /password-resets` manda el link de recupero por email, en segundo plano. Por qué Brevo y qué hay que configurar en su cuenta: [ADR-0001](docs/adr/0001-proveedor-de-email.md).

| Variable | Descripción | Obligatorio |
|---|---|---|
| `EMAIL_PROVIDER` | `console` (por defecto) escribe el link en la salida estándar. Solo arranca con `ENVIRONMENT=development` o `test`: en cualquier otro entorno el servicio no inicia con `console`. `brevo` manda por la API transaccional de Brevo | No |
| `EMAIL_API_KEY` | Clave de la API del proveedor. En producción va en SSM (ADR-0007) | Con un proveedor real |
| `EMAIL_FROM` | Remitente de los emails; con `brevo` tiene que ser un remitente verificado en la cuenta | Con un proveedor real |
| `PASSWORD_RESET_URL` | URL de la pantalla de la web; el link es `<PASSWORD_RESET_URL>#token=...` (el fragmento no llega a ningún access log) | No (por defecto `http://localhost:5173/reset-password`) |

Límites por cuenta, en Redis (`ratelimit:<acción>:<sha256 del email>`; si Redis no responde, no limitan):

- **Recupero:** 3 pedidos por hora por email. Del cuarto en adelante la respuesta es el mismo `202`, pero no se genera token ni se manda nada, así que el límite no revela qué cuentas existen.
- **Login:** 10 intentos fallidos cada 15 minutos por email, exista la cuenta o no. El siguiente da `429`; un login correcto limpia el contador.

### Autenticación de dos factores (SCRUM-23)

`POST /users/me/mfa/setup` genera el secreto TOTP y devuelve el `otpauthUri` para que el cliente dibuje el QR; `POST /users/me/mfa/enable` confirma con el primer código, activa el 2FA y devuelve 10 códigos de recuperación (se muestran una sola vez y se guardan hasheados con Argon2). El secreto se guarda cifrado con Fernet.

| Variable | Descripción | Obligatorio |
|---|---|---|
| `MFA_ENCRYPTION_KEY` | Clave Fernet que cifra los secretos TOTP. En producción va en SSM (ADR-0007) y no se cambia mientras haya cuentas con 2FA: los secretos guardados dejarían de poder leerse. Sin ella, los endpoints de `/users/me/mfa` fallan | Para usar 2FA |
| `GOOGLE_CLIENT_IDS` | Client ids de OAuth (web y Android) separados por coma, para los que se acepta un ID token de Google (`POST /sessions/google`). Vacía, el login con Google responde `503`. No es un secreto | Para el login con Google |

Para generar una:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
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

## Eventos que publica

`identity` publica eventos de dominio al bus (RabbitMQ) con el cliente compartido `discordia-pubsub`. El envelope, los nombres y quién consume cada uno están en [`arquitectura/eventos.md`](https://github.com/Discordia-Grupo-16/docs/blob/develop/arquitectura/eventos.md).

| Evento | Cuándo | `data` |
| --- | --- | --- |
| `identity.user.suspended` | El staff suspende una cuenta (`POST /admin/users/{user_id}/suspension`) | `{ userId, suspendedBy }` |
| `identity.user.reactivated` | El staff reactiva una cuenta suspendida (`DELETE /admin/users/{user_id}/suspension`) | `{ userId, reactivatedBy }` |

El orden es: se marca la cuenta y se revocan sus sesiones en la misma transacción, después se agregan los `jti` al denylist de Redis y recién al final se publica. El `correlationId` del evento sale del header `X-Correlation-Id` del gateway, si es un UUID válido.

La publicación es *best effort*: si falla, se loguea el error y el endpoint responde 200 igual, porque la cuenta ya quedó suspendida y sus tokens revocados.

## Correr `identity` solo

Con `EVENT_BUS_ENABLED=true` (el valor por defecto), `identity` **no arranca si no encuentra el broker**. El host `rabbitmq` del `docker-compose.yml` solo existe dentro del stack de `docs/infra` (`discordia-docs`), que levanta todos los servicios juntos.

Si corrés `identity` solo y no tenés ese stack levantado, desactivá el bus en tu `.env`:

```env
EVENT_BUS_ENABLED=false
```

Con el bus desactivado los eventos solo se loguean y no se publican: suspender una cuenta anda igual (marca, revoca sesiones y responde), pero nadie se entera, así que `chat` no corta los sockets abiertos de esa cuenta.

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
