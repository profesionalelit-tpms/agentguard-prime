# ADR-0020: Resolución de tenant — claim JWT principal, subdominio como fallback

- **Estado:** Aceptado (implementado en la Fase 2)
- **Fecha:** 2026-12-02
- **Fase:** 2

## Contexto

Cada petición tiene que pertenecer a un tenant, y el tenant no puede
venir de un dato que el cliente controle a su antojo: si un agente del
tenant A pudiera decir "soy del tenant B", el aislamiento multi-tenant
se cae. Al mismo tiempo, el gateway tiene que funcionar en local
(`localhost`, IPs) sin obligar a montar DNS por tenant.

Referencias: ADR-0009 (PostgreSQL + RLS forzado por tenant); ADR-0016
(fail-closed); patrón Breeze RMM (el tenant se propaga desde la
identidad, nunca del cuerpo de la petición).

## Decisión

- **Fuente principal: el claim `tenant` del JWT.** El token lo firma
  el emisor (ADR-0019), así que el tenant viene autenticado, no
  declarado por el cliente.
- **Fallback: el subdominio del Host** (`acme.localhost` -> `acme`,
  `acme.example.com` -> `acme`). Solo se usa cuando el JWT no trae
  tenant (no es el caso normal en la Fase 2, pero deja la puerta
  abierta a clientes sin JWT).
- **Si ambos existen y difieren -> 403 (tenant mismatch).** Un token
  de un tenant no se puede usar desde el subdominio de otro.
- **Las direcciones IP nunca aportan tenant.** En la integración de la
  Fase 2 se encontró el fallo: el Host `127.0.0.1:8000` se interpretaba
  como subdominio y daba tenant `127`, lo que rechazaba con 403 todas
  las llamadas en local. Ahora las IPv4/IPv6 devuelven "sin tenant" y
  el tenant viene solo del JWT. Hay test de regresión para IPv4 e IPv6.
- **`localhost` solo, el dominio pelado y `www` tampoco aportan
  tenant.**

## Alternativas descartadas

- **Tenant solo del JWT (sin fallback de subdominio):** más simple y
  más seguro, pero impide el enrutado por host que el despliegue
  multi-tenant necesitará después. Se mantiene el fallback, con la
  regla de mismatch como red de seguridad.
- **Tenant del cuerpo de la petición o de un header `X-Tenant`:** lo
  controla el cliente sin firmar; un agente podría pedir datos de otro
  tenant cambiando un campo. Rechazado por diseño.
- **Tenant de la ruta (`/tenants/acme/...`):** el tenant quedaría en
  URLs, logs y cachés; además obligaría a duplicar rutas por tenant.
  Rechazado.
- **Confiar en el subdominio por encima del JWT:** el Host lo controla
  quien hace la petición (y los proxies lo reescriben); el JWT firmado
  es la única fuente en la que se puede confiar.

## Consecuencias

- **Positivo:** el tenant está autenticado por firma; el mismatch se
  detecta antes de tocar ninguna herramienta.
- **Positivo:** en local funciona sin DNS: basta el JWT.
- **Negativo:** el gateway tiene que resolver el tenant en cada
  petición (coste despreciable frente a la llamada a la herramienta).
- **Negativo:** un token sin claim `tenant` depende del Host; en la
  práctica el emisor siempre lo incluye.
- **Pendiente:** en la fase multi-tenant, el `tenant_id` resuelto aquí
  debe llegar a PostgreSQL (RLS) y a la auditoría por tenant; el
  middleware de tenant no debe re-resolverse en cada servicio.
