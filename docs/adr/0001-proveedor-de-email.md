# ADR-0001: Brevo como proveedor de email del recupero de contraseña

- **Estado:** Aceptado
- **Fecha:** 2026-11-04
- **Decisores:** Felipe Abad Mustillo (Persona 6, dueño de SCRUM-20). El taller de contratos del 29/10 dejó esta elección en su mano y la dio por aprobada por el equipo sin otra ronda.
- **Servicios afectados:** `identity` (manda el email). Afecta a quien carga los secretos en SSM ([ADR-0007](https://github.com/Discordia-Grupo-16/docs/blob/develop/adr/0007-gestion-de-secretos.md), [ADR-0015](https://github.com/Discordia-Grupo-16/docs/blob/develop/adr/0015-gestion-de-configuracion.md)) y a la red de ECS Fargate (ver "Consecuencias").

## Contexto

La historia SCRUM-20 (recupero de contraseña) manda a la persona un link con un token de un solo uso. Si el email no llega, la función no existe: el criterio de cierre del sprint pide que en AWS "¿Olvidaste tu contraseña?" mande **un email real**, a la casilla del usuario y no solo a la del dueño de la cuenta del proveedor, porque la demo del CP3 la va a hacer cualquier integrante con cualquier dirección.

Restricciones que mandaron en la decisión:

- **Costo cero.** Es un trabajo práctico: no hay presupuesto para email. Tiene que haber un plan gratuito que alcance para la demo y las pruebas.
- **Cualquier destinatario sin dominio propio.** A la fecha el equipo no tiene un dominio con DNS que podamos tocar. Un proveedor que, sin dominio verificado, solo entrega a una casilla fija no sirve.
- **Poco tiempo.** El backend del recupero tiene que estar en AWS el 05/11. No hay margen para trámites de habilitación que tarden días.
- **Secretos fuera del repo.** La clave del proveedor es un secreto: va a SSM y nunca al código ni al historial ([ADR-0007](https://github.com/Discordia-Grupo-16/docs/blob/develop/adr/0007-gestion-de-secretos.md), red line de la consigna).
- **El envío no puede revelar si una cuenta existe.** Por CA4 la respuesta de `POST /password-resets` es siempre el mismo `202`, así que el email se manda en segundo plano y un fallo del proveedor se loguea, no se propaga.

## Opciones consideradas

### Opción A — Brevo (API transaccional)

- A favor: plan gratuito de 300 emails por día (el cupo se comparte entre transaccionales y marketing), de sobra para la demo y las pruebas; API HTTP simple (`POST /v3/smtp/email` con la clave en el header `api-key`), que se llama con `httpx`, que `identity` ya tiene como dependencia; permite verificar un remitente sin comprar un dominio.
- En contra: sin dominio propio el remitente no se puede autenticar (SPF/DKIM/DMARC) y la entregabilidad es peor: el email puede caer en spam. Tiene una protección de IPs de la API que puede cortar los envíos desde AWS (ver "Consecuencias").

### Opción B — Resend

- A favor: la mejor experiencia de desarrollo de las cuatro; API muy simple.
- En contra: sin un dominio verificado solo entrega a la casilla de la cuenta que creó la clave. Eso es exactamente el caso que no podemos aceptar; con dominio propio sería la opción más cómoda.

### Opción C — Amazon SES

- A favor: ya estamos en AWS ([ADR-0006](https://github.com/Discordia-Grupo-16/docs/blob/develop/adr/0006-proveedor-cloud-y-cicd.md)), así que la autenticación sería con el rol IAM de la tarea y no habría una API key que guardar en SSM; costo despreciable.
- En contra: las cuentas nuevas arrancan en *sandbox*: solo se manda a direcciones verificadas una por una, y salir de ahí exige pedirle a AWS acceso a producción, un trámite con espera y aprobación que no controlamos. También pide verificar el remitente, idealmente un dominio. Con la fecha del 05/11 es un riesgo que no hace falta correr.

### Opción D — SMTP de una casilla personal (Gmail)

- A favor: no hay que abrir ninguna cuenta nueva.
- En contra: depende de la cuenta personal de una persona y de una contraseña de aplicación suya; Google limita y puede bloquear los envíos automáticos; es la peor opción para un secreto que debe poder rotarse. Descartada.

## Decisión

Elegimos **Brevo** (Opción A), usando su API HTTP y no su relay SMTP.

Lo que desempató: de las opciones con costo cero, solo Brevo cumple a la vez "entrega a cualquier dirección sin dominio propio" y "se puede tener andando hoy". Resend falla la primera condición y SES la segunda. No se elige por ser el mejor proveedor, sino por ser el único que cumple las dos restricciones duras con el equipo que tenemos.

Se usa la API HTTP y no SMTP porque no suma ninguna dependencia (`httpx` ya está), se prueba sin red con `httpx.MockTransport`, y el error del proveedor llega como un código HTTP que podemos loguear.

La integración queda detrás de un `Protocol` (`EmailSender`) y se elige con `EMAIL_PROVIDER`. El código no conoce a Brevo fuera de `app/integrations/email.py`: si más adelante hay dominio propio, cambiar a Resend o a SES es agregar una clase de unas treinta líneas y cambiar una variable, sin tocar el servicio ni los tests del recupero.

## Consecuencias

**Positivas**

- El recupero manda emails reales a cualquier casilla, sin costo y sin comprar nada.
- El proveedor es reemplazable: el dominio del recupero (límites, token, transacción) no depende de Brevo.
- Toda la configuración entra por cuatro variables (`EMAIL_PROVIDER`, `EMAIL_API_KEY`, `EMAIL_FROM`, `PASSWORD_RESET_URL`), y solo `EMAIL_API_KEY` es un secreto.
- Con `EMAIL_PROVIDER=console` el desarrollo local no necesita cuenta de ningún proveedor.

**Negativas / costo que aceptamos**

- **Entregabilidad limitada sin dominio propio.** Brevo no autentica direcciones de servicios gratuitos (Gmail, Yahoo): si el remitente es una de esas, Brevo reemplaza el remitente por uno propio o el mensaje queda sin autenticar, y hay más chances de que llegue a spam. Para la demo se avisa que se revise la carpeta de spam. Con un dominio propio y los registros DNS de Brevo (código, DKIM y DMARC) se resuelve.
- **Tope de 300 emails por día**, compartido con cualquier otro envío de la cuenta. Alcanza para la demo; no para tráfico real. El límite por cuenta de `identity` (3 pedidos por hora por email) ayuda a no gastarlo.
- **Protección por IP de la API de Brevo.** Brevo registra desde qué IPs se usa cada clave y, pasado un período, puede bloquear las llamadas de IPs no autorizadas aunque la clave sea válida. Las tareas de ECS Fargate pueden cambiar de IP en cada reinicio, así que un bloqueo dejaría de mandar emails sin que el endpoint falle (el `202` no depende del envío). Hay que desactivar el bloqueo en la cuenta o autorizar las IPs de salida.
- **Dependencia de un tercero** para una función que el usuario percibe como del sistema. Un proveedor caído deja el recupero mudo; el servicio lo registra en el log (`password reset email failed`) pero no lo muestra al usuario.

**Qué queda pendiente por esta decisión**

- Cargar `EMAIL_API_KEY` en SSM y las otras tres variables en la task definition de `identity` (Tomás), antes del `v0.3.0-rc.1`.
- Resolver la protección por IP de Brevo para AWS (desactivarla o fijar la IP de salida) y verificarlo con un email real desde el entorno desplegado.
- Si el equipo consigue un dominio, autenticarlo en Brevo y usar un remitente de ese dominio.
- Cuando haya forma de verlo, mirar en el APM si los envíos fallan, porque hoy solo quedan en el log.

## Referencias

- SCRUM-20 — Recupero de contraseña. Sección 3.2 del plan del sprint y resultado del taller del 29/10 (punto 5).
- [ADR-0006](https://github.com/Discordia-Grupo-16/docs/blob/develop/adr/0006-proveedor-cloud-y-cicd.md), [ADR-0007](https://github.com/Discordia-Grupo-16/docs/blob/develop/adr/0007-gestion-de-secretos.md) y [ADR-0015](https://github.com/Discordia-Grupo-16/docs/blob/develop/adr/0015-gestion-de-configuracion.md).
- Planes y límites de Brevo: <https://help.brevo.com/hc/en-us/articles/208580669>
- Seguridad de la API por IP: <https://help.brevo.com/hc/en-us/articles/5740111683858> y <https://developers.brevo.com/docs/ip-security.md>
- Autenticación del dominio remitente: <https://help.brevo.com/hc/en-us/articles/12163873383186>
