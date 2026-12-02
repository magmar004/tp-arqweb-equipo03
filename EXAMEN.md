# Primer Final – Arquitectura Web (2026)

## Identificación
* **Estudiante:** Alba Martínez
* **Materia:** Arquitectura WEB
* **Examen:** Primer Final (Examen práctico individual)
* **Docente:** Rodrigo Benítez
* **Variante elegida:** Variante C – Autenticación y Autorización del API con JWT
* **Repositorio:** https://github.com/magmar004/tp-arqweb-equipo03
* **Rama de trabajo:** `Primer-Final-CNA`
* **Commit base del TP II:** `3d9aefbcc65c2a7bad04dfdaf4213e03469b6b6c`

## Cómo ejecutar
1. Asegurarse de estar en la rama `Primer-Final-CNA`.
2. Ejecutar pruebas unitarias y de contrato (sin red externa):
   `make examen-test`
3. Ejecutar pruebas end-to-end (`T1`–`T4`) levantando servicios y stub si corresponde:
   `make examen-e2e`
4. Generar verificación de requisitos en `resultados/verificacion.json`:
   `bash examen/verificar.sh`

## Decisiones tomadas
* Se valida el JWT en el gateway Nginx mediante `auth_request` consultando a `auth-svc` (con caché de validación acotada a un máximo de 30 segundos, justificada en `ADR-011`).
* Las contraseñas/secretos de clientes máquina se almacenan hasheados con `bcrypt` o `argon2` (nunca en texto plano).
* Ante la caída o falta de respuesta de `auth-svc`, las rutas `/v2/*` protegidas fallan de forma segura devolviendo `503` en JSON sin dejar pasar peticiones sin autenticar, mientras el monolito sigue respondiendo `200`.
* No se modifica el código fuente del monolito.

## Limitaciones conocidas
* La caché de validación (como máximo 30 segundos) implica que un token ya emitido podría tardar hasta el TTL configurado en la caché si no se invalida vía `POST /v2/auth/revoke`, el cual aplica rechazo en un máximo de 5 segundos.
* Las pruebas de entorno en VM (`EX-C-E1-*`) dependen de la configuración local de red y contenedores en VirtualBox/Ubuntu.

## Evidencias y resultados del Experimento E1
* **Capturas en `examen/evidencias/`:** `EX-C-CI-actions.png`, `EX-C-E1-01-curl.png`, `EX-C-E1-02-latencia.png` y `EX-C-E1-03-caida-auth.png`.
* **E1-01 (`curl -i`):** 10 llamadas HTTPS cubriendo `200`, `401`, `403` y `503`; `client-reader` con `jti` `adc5332b-c98b-43fa-88d8-c744c1f6380c` y `client-auditor` con `jti` `11de18fd-2f71-407d-bea8-a357a182454f`.
* **E1-02 (Latencia p95 en 100 peticiones):** `p95` con validación `7.86 ms` (avg `5.67 ms`) vs sin validación `7.35 ms` (avg `5.58 ms`), diferencia de `0.51 ms`.
* **E1-03 (Caída de `auth-svc` por 60 s):** `HTTP 503` durante los 60 s (`0` peticiones `200` sin autenticar) y recuperación en `12.78 ms` (`HTTP 200`).

## Estado de requisitos (R1–R5)
* **R1 – Emisión JWT y TTL (15 min):** `completo`
* **R2 – Validación en gateway (`auth_request` / caché <= 30 s):** `completo`
* **R3 – Control de acceso por scopes / roles y fallo seguro `503`:** `completo`
* **R4 – Clientes máquina con secreto hasheado y revocación (`<= 5 s`):** `completo`
* **R5 – Métricas Prometheus y contrato OpenAPI:** `completo`