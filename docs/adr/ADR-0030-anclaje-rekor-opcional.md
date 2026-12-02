# ADR-0030: Anclaje opcional de lotes en Sigstore Rekor, apagado por defecto

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 5

## Contexto

La cadena de auditoría por tenant (ADR-0005) detecta manipulación
por terceros y errores, pero **no protege contra el propio operador**:
quien controla el servidor y las claves Ed25519 puede reescribir toda
la cadena desde el génesis y firmarla de nuevo, y el verificador no
tendría forma de notarlo. La única protección real contra el operador
es publicar algo fuera de su control, en un registro que no se pueda
reescribir.

Sigstore Rekor es un registro de transparencia público, append-only:
una vez publicado un hash, no se puede "despublicar" ni modificar sin
que se note. Anclar el hash de cada lote firmado en Rekor convierte
una reescritura de la cadena en algo detectable: los hashes antiguos
ya están publicados fuera.

La decisión que quedaba pendiente en ADR-0005 era el diseño exacto
del anclaje: qué se publica, cuándo, cómo se verifica y qué pasa
cuando no se puede comprobar.

## Decisión

1. **Anclaje apagado por defecto.** La variable
   `AGENTGUARD_AUDIT_REKOR` vale `0` salvo que el operador la ponga a
   `1`. Sin anclaje, el verificador devuelve `PARTIAL` como mejor
   resultado (ADR-0031): nunca se presenta una cadena sin anclar como
   verificación total.
2. **Del sistema solo salen hashes, nunca contenido de eventos.** Lo
   que se publica en Rekor es el hash del último evento de un lote
   firmado (`batch_hash`), con `rekor-cli upload --artifact-hash
   <hash>`. El contenido de las entradas (agente, acción, motivo)
   no sale del servidor.
3. **Un registro de anclaje por lote** en
   `<tenant>.anchors.jsonl`, con `batch_seq`, `batch_hash`,
   `rekor_uuid` (o `null` si aún no se publicó), `timestamp` y
   `status` (`pending` | `anchored` | `unverified`).
4. **Verificación contra el log público.** Para comprobar un anclaje,
   el verificador pide la entrada por su UUID a Rekor y compara su
   hash con el `batch_hash` del lote. La clave pública del log se
   verifica **desde el TUF trusted root de Sigstore**
   (`https://tuf-repo-cdn.sigstore.dev`), nunca desde el propio log
   ni desde un archivo que el operador pueda haber escrito: aceptar
   la clave del log sería dejar que el operador fabricara un log
   falso y lo "verificara" consigo mismo.
5. **Stub honesto hasta que haya Rekor real.** El módulo
   `gateway/audit/rekor.py` implementa el procedimiento completo, pero
   si el anclaje está activado y no hay `rekor-cli` instalado o no hay
   red, `anchor()` falla con un error claro y `verify_anchor()`
   devuelve `None` (no comprobable). Nunca se devuelve un éxito
   fingido: un anclaje no comprobable se traduce en `INCOMPLETE` en
   el verificador.

Procedimiento exacto de activación (también en el docstring de
`gateway/audit/rekor.py`):

```sh
# 1. Instalar rekor-cli (https://docs.sigstore.dev/)
# 2. Activar el anclaje
export AGENTGUARD_AUDIT_REKOR=1
# 3. Publicar el hash de cada lote firmado (solo el hash, nunca contenido)
rekor-cli upload --artifact-hash <hash-del-lote>
# 4. Guardar el UUID devuelto en <tenant>.anchors.jsonl (status "anchored")
# 5. Verificar con: python -m gateway.audit verify <tenant> --public-key <tenant>.pub
```

## Alternativas descartadas

- **Publicar cada evento en Rekor:** protege más, pero multiplica
  las llamadas a un servicio externo por el número de eventos y
  añade latencia al camino de cada decisión del gateway. Anclar por
  lote (cada 10 eventos por defecto) da la misma garantía contra
  reescritura con una fracción del coste.
- **Publicar el contenido del evento (o su hash con el contenido
  adjunto):** Rekor acepta artefactos, pero subir el contenido
  filtraría datos de auditoría (agentes, acciones, motivos) a un
  registro público. Solo el hash, siempre.
- **Anclaje encendido por defecto:** obligaría a depender de Rekor
  (red + `rekor-cli`) desde el primer día, incluso en laboratorio o
  sin conexión. El anclaje es una garantía adicional, no un requisito
  para que la cadena funcione; por defecto la cadena local basta y el
  verificador lo dice explícitamente (`PARTIAL`).
- **Otro registro de transparencia (p. ej. un log propio):** un log
  operado por el mismo operador no protege contra el operador. El
  valor de Rekor es ser un tercero público e independiente.
- **Confiar en la clave del log servida por el propio log:** un
  atacante que controla el servidor podría servir un log falso con su
  propia clave. La clave se verifica desde el TUF trusted root de
  Sigstore, fuera del control del operador.

## Consecuencias

- **Positivo:** con el anclaje activado y comprobado, una reescritura
  de la cadena por el operador se detecta: los hashes antiguos ya
  están publicados en Rekor y no coinciden con la cadena reescrita.
- **Positivo:** el anclaje no cambia el camino de las decisiones del
  gateway: se publica por lote, fuera de la petición, y solo salen
  hashes.
- **Negativo:** sin anclaje, la protección contra el operador es nula
  (ver ADR-0005); el verificador lo dice en cada resultado `PARTIAL`,
  y eso es incómodo a propósito.
- **Negativo:** activar el anclaje añade una dependencia externa
  (Rekor + `rekor-cli` + red) y una gestión de UUIDs por lote; si
  Rekor cae, la verificación de anclajes pasa a `INCOMPLETE`, no a
  éxito.
- **Pendiente:** el trabajo que publica los hashes tras cada lote
  firmado (hoy `anchor()` es callable pero nadie lo invoca desde el
  gateway); la rotación de claves Ed25519 por tenant y qué hacer con
  los anclajes antiguos al rotar.
