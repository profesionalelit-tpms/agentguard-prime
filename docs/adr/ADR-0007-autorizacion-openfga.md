# ADR-0007: Autorización con OpenFGA (ReBAC estilo Zanzibar)

- **Estado:** Aceptado (diseño previsto; la implementación llega en una fase posterior)
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

Las políticas OPA (ADR-0004) responden "¿está permitida esta acción en
general?", pero no responden "¿puede **este agente** tocar **este
recurso concreto** de **este tenant**?". Ejemplos: el agente de
inventario puede leer el stock de la tienda A, pero no el de la tienda
B; el agente de soporte puede ver los pedidos del tenant X, pero no
reembolsarlos. Eso es autorización de grano fino sobre relaciones, y
crece en complejidad con cada tenant, rol y recurso nuevo.

Referencia: Google Zanzibar (sistema de autorización de Google) y su
implementación abierta OpenFGA.

## Decisión

La autorización de grano fino se hace con **OpenFGA** (CNCF, Apache 2.0),
como servicio en el mismo `docker-compose.yml`, con modelo **ReBAC**
(relationship-based access control, estilo Zanzibar):

- Se modelan relaciones: `agente:ventas es lector de documento:pedido-123`,
  `tenant:acme es dueño de tienda:tienda-a`.
- La pregunta que responde OpenFGA es siempre de la forma:
  "¿puede **este agente** hacer **esta acción** sobre **este recurso**
  de **este tenant**?".
- El gateway consulta a OPA (política general) **y** a OpenFGA (relación
  concreta); ambas deben permitir. Si OpenFGA no responde, se deniega
  (fail-closed, ADR-0016).

## Alternativas descartadas

- **Solo RBAC clásico (roles fijos en una tabla):** funciona con pocos
  roles, pero no expresa "este agente concreto sobre este recurso
  concreto"; con muchos tenants y recursos, la tabla de roles explota
  y cada excepción exige un rol nuevo.
- **Solo OPA con datos de relaciones cargados:** OPA puede evaluar
  relaciones si se le cargan los datos, pero hay que sincronizarle
  cada cambio de relación y su modelo de datos no está pensado para
  grafos de permisos; OpenFGA está diseñado exactamente para eso.
- **Casbin:** más ligero y en varios lenguajes, pero su modelo es
  principalmente RBAC/ABAC con archivos de configuración; ReBAC de
  OpenFGA expresa mejor "quién puede qué sobre qué" en multi-tenant.
- **Implementación propia de permisos en PostgreSQL:** se puede hacer,
  pero es reinventar Zanzibar con más errores y sin herramientas de
  verificación de modelos.

## Consecuencias

- **Positivo:** el modelo de permisos es explícito y auditable; se
  puede preguntar "¿quién puede leer este pedido?" y obtener la lista.
- **Positivo:** OpenFGA es un proyecto CNCF maduro, con SDK en Python
  y almacenamiento en PostgreSQL (el mismo de ADR-0009).
- **Negativo:** un servicio más en el compose y un modelo nuevo que
  aprender (ReBAC); la curva inicial es mayor que un simple RBAC.
- **Negativo:** cada llamada autorizada suma una consulta a OpenFGA;
  se mitiga con caché de decisiones con TTL corto en el gateway
  (y la caché nunca convierte un "no" en "sí" por caducidad: ante duda,
  se vuelve a preguntar).
- **Pendiente:** definir el modelo de autorización (tipos, relaciones
  y tuplas iniciales) en la fase de identidad y multi-tenant.
