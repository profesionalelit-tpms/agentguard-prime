# ADR-0055: Deuda de ataques como xfail estricto — los 11 tests en rojo se esperan en rojo

- **Estado:** Aceptado (Fase 11, 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 11 (CI/CD)

## Contexto

Al cierre de la Fase 10 la suite completa está en 989 passed, 5
skipped y **11 failed** (cobertura del 86% sobre `gateway/`).
Los 11 fallos son los huecos de deuda conocida de ADR-0053 §2 y
`docs/ATAQUES.md`: cada test afirma el resultado esperado y el
sistema devuelve otra cosa; el fallo visible ES el hallazgo.

La Fase 11 pone la CI en marcha (ADR-0054). Una CI que exige
"todo verde" obligaría a hacer una de estas tres cosas, todas
malas:

1. **Arreglar los 11 huecos deprisa** para que la CI pase: los
   huecos exigen componentes nuevos (detección con estado,
   revocación, backoff del outbox) o son decisiones de
   despliegue/modelo; un arreglo apresurado sería un arreglo a
   medias, y ADR-0053 §3 lo prohíbe ("un hueco que no se puede
   corregir barato no se deja a medias: se revierte y se registra
   como deuda").
2. **Borrar o saltar los 11 tests** para que la CI pase: el hueco
   dejaría de verse y la próxima persona no sabría que existe.
   La deuda invisible es deuda olvidada.
3. **Dejar la CI en rojo permanente** ("ya sabemos que falla"):
   un build siempre rojo no dice nada; la primera regresión real
   se pierde entre 11 fallos conocidos.

ADR-0053 §3 ya fijó la regla: "los 11 tests en rojo son deuda, no
ruido: si uno pasa a verde sin un cambio documentado, es
sospechoso". Este ADR decide el mecanismo que hace cumplir esa
regla en CI.

## Decisión

Los 11 tests de deuda se marcan con `@pytest.mark.xfail(strict=True)`:

| Hueco | Test | Archivo |
|---|---|---|
| H-A2 | `test_inyeccion_multiturno_fragmentada` | `tests/test_attacks_injection_exfiltration.py` |
| H-A4 | `test_bypass_por_base64` | `tests/test_attacks_injection_exfiltration.py` |
| H-A7 | `test_exfiltracion_lenta_fragmentos_sin_acumulacion` | `tests/test_attacks_injection_exfiltration.py` |
| H-2 | `test_e4_lab_issuer_mints_owner_token_unauthenticated` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-4 | `test_e10_token_wrong_resource_accepted_at_gateway` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-5 | `test_s5_env_leak_in_fake_runtime` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-6 | `test_s6_host_binary_runs_in_fake_runtime` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-7 | `test_p4_no_token_revocation_mechanism` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-8 | `test_d5_no_body_size_limit_without_detection` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-9 | `test_d7_outbox_retry_loop_has_no_backoff_or_limit` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-10 | `test_d8_outbox_claimed_rows_stuck_forever` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |

Cada marca lleva su `reason` con el id del hueco (p. ej.
`reason="H-A2: deuda conocida, ver ADR-0053"`), para que el
informe de pytest diga por qué se espera el fallo sin tener que
buscarlo.

### Por qué xfail estricto y no un job separado

La alternativa considerada era un job de CI aparte ("deuda") que
corriera los 11 tests y cuyo rojo no bloqueara el build. Se
descarta por tres motivos:

1. **Un job que siempre está en rojo no dice nada.** Es el mismo
   problema que dejar la CI en rojo permanente, solo que con otro
   nombre: al cabo de una semana nadie lo mira, y una regresión
   nueva dentro de ese job (un test de deuda que cambia de
   comportamiento) pasa desapercibida.
2. **El xfail estricto convierte el cambio de estado en un
   evento que hay que atender.** Con `strict=True`, si un test
   pasa a verde el build FALLA (XPASS). El cambio de estado no se
   puede ignorar: alguien tiene que mirar por qué pasó y decidir
   qué significa. Un job separado con rojo permitido no obliga a
   nadie a mirar.
3. **Un solo build, un solo veredicto.** La CI tiene que poder
   decir "verde" con la deuda dentro: 989 passed + 11 xfailed +
   5 skipped es verde y es honesto. Dos jobs con dos veredictos
   ("tests verde, deuda roja") invitan a leer solo el primero.

### Qué significa un XPASS y qué hacer si ocurre

Un XPASS es un test marcado xfail que **pasa** (el sistema ya
devuelve el resultado esperado). Hay exactamente dos
posibilidades, y hay que distinguirlas antes de tocar nada:

1. **El hueco se cerró de verdad.** Alguien implementó el
   arreglo (p. ej. la revocación de tokens de H-7) y el test lo
   verifica. Entonces:
   - Quitar la marca `xfail` del test (ahora es un test normal
     en verde).
   - Actualizar `docs/ATAQUES.md` (mover el hueco de "deuda" a
     "corregidos"), `docs/FALLOS-CONOCIDOS.md` (quitarlo de la
     tabla) y abrir un ADR nuevo que registre el arreglo (los
     ADR aceptados no se reescriben, ver ADR-0001).
   - El XPASS queda así convertido en cierre documentado, no
     en silencio.
2. **El test dejó de detectar el hueco (falso negativo).** El
   sistema sigue vulnerable pero el test ya no lo ve (p. ej. el
   test asume una respuesta que cambió de forma, o el fixture
   ya no reproduce el ataque). Entonces:
   - NO quitar la marca xfail ni dar el hueco por cerrado.
   - Arreglar el test para que vuelva a fallar contra el sistema
     vulnerable (el fallo visible ES el hallazgo) y documentar
     qué cambió en el test y por qué.

En ambos casos, un XPASS nunca se "arregla" quitando la marca
sin más ni cambiando el test para que vuelva a fallar sin
entender por qué pasó. Si no se sabe cuál de las dos es, se
investiga antes de pushear: un XPASS sin explicación es una
señal, no un estorbo.

### Reglas que se fijan

- **Solo estos 11 tests llevan xfail.** Añadir un xfail nuevo
  exige añadir el hueco a `docs/ATAQUES.md`,
  `docs/FALLOS-CONOCIDOS.md` y ADR-0053 (o un ADR nuevo que lo
  disponga), con su severidad y su motivo. Un xfail sin
  documento es deuda escondida.
- **Nunca `strict=False`.** Un xfail no estricto que pasa a verde
  se reporta como XPASS pero no falla el build: es exactamente
  el silencio que este ADR quiere evitar.
- **El `reason` es obligatorio** y nombra el hueco (H-A2, H-7…),
  para que el informe de pytest sea legible sin abrir el ADR.

## Consecuencias

- La CI puede estar en verde con la deuda dentro: 989 passed,
  11 xfailed, 5 skipped. El verde significa "nada nuevo roto y
  la deuda sigue donde estaba", no "no hay deuda".
- Cualquier hueco que se cierre se detecta solo: el XPASS falla
  el build y obliga a documentar el cierre. Cualquier test de
  deuda que deje de detectar también se detecta solo, por el
  mismo mecanismo.
- El coste es disciplina: cada XPASS exige una investigación y
  una actualización de docs antes de pushear. Es el precio de no
  perder la deuda de vista.
