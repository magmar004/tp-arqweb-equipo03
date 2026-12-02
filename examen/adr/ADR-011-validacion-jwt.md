# ADR-011: Validación de tokens JWT para la Variante C

* **Estado:** Aceptada
* **Fecha:** 2026-12-01
* **Contexto:** En el TP II, las rutas `/v2/*` expuestas a través del gateway Nginx no exigen autenticación ni autorización por scopes para clientes máquina.

## Decisión
Validar los tokens JWT emitidos por `auth-svc` en el gateway Nginx mediante `auth_request` hacia un endpoint interno de validación/autorización de `auth-svc`, pasando el scope requerido para cada ruta (`/v2/*`, excluyendo `POST /v2/auth/token`).

Se permite una caché de validación de resultados con un **TTL máximo de 30 segundos** por clave de token/scope/revocación, y la revocación explícita mediante `POST /v2/auth/revoke` (`{ "jti": "..." }`) debe surtir efecto en **como máximo 5 segundos**.

## Alternativa descartada
Validar el JWT de forma independiente dentro de cada microservicio (`search-svc`, `audit-svc`, `export-svc`). Se descartó como enfoque principal porque duplica lógica de verificación, manejo de errores `401`/`403` y consulta de revocaciones en múltiples servicios, aumentando el acoplamiento y la superficie de inconsistencia.

## Impacto en latencia y acoplamiento
* **Latencia:** Agrega el tiempo de ida y vuelta de `auth_request` (o lectura desde caché de hasta 30 s) en cada petición a `/v2/*`.
* **Acoplamiento:** El gateway queda acoplado a la disponibilidad de `auth-svc` para autorizar rutas `/v2/*`, pero los servicios downstream reciben cabeceras/contexto ya validados sin reimplementar la lógica base de autenticación.

## Comportamiento si cae `auth-svc` y consecuencias negativas
* Si `auth-svc` no responde o está detenido, el gateway responde **`503` en formato JSON** para las rutas protegidas y **nunca** deja pasar peticiones sin autenticar. El monolito continúa respondiendo **`200`**.
* **Consecuencias negativas:** Una caída de `auth-svc` deja indisponibles las rutas `/v2/*` protegidas mientras dure la falla (o hasta que expire la caché de como máximo 30 s), y se requiere un mecanismo rápido (≤ 5 s) para propagar revocaciones de `jti`.