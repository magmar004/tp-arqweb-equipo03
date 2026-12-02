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