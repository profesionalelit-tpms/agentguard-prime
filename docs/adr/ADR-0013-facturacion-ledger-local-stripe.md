# ADR-0013: Facturación — ledger de uso local con idempotency_key como fuente de verdad, Stripe Billing Meters como destino

- **Estado:** Aceptado (diseño previsto; la implementación llega en una fase posterior)
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

El SaaS multi-tenant cobra por uso (llamadas al gateway, ejecuciones
en sandbox, eventos procesados). Si el conteo de uso depende de un
servicio externo, un fallo de red o un reintento puede cobrar dos veces
o no cobrar nada. La fuente de verdad del uso tiene que estar en casa,
ser idempotente y poder reconciliarse con el proveedor de cobro.

## Decisión

- **Ledger de uso local como fuente de verdad.** Cada unidad de uso
  facturable se registra en una tabla append-only en PostgreSQL
  (ADR-0009), con `idempotency_key` único por operación. Un reintento
  con la misma clave no crea un segundo registro: la clave es la
  garantía contra el doble cobro.
- **Stripe Billing Meters como destino.** El uso se envía a Stripe
  (meters) para facturar. El envío es asíncrono (vía outbox, ADR-0009)
  y reconciliable: en cualquier momento se puede comparar el ledger
  local con lo que Stripe tiene registrado.
- **Mock en laboratorio.** En el entorno de desarrollo y en los tests,
  Stripe se sustituye por un mock local que registra lo que recibiría,
  para no depender de red ni de claves reales ni de gastar dinero.

## Alternativas descartadas

- **Stripe como única fuente de verdad:** si Stripe falla o el envío
  se pierde, el uso desaparece; y si se reintenta sin idempotencia, se
  cobra dos veces. La fuente de verdad debe ser local.
- **Facturación por conteo en memoria o en logs:** se pierde al
  reiniciar y no se puede reconciliar; no es una fuente de verdad.
- **Cobro por suscripción plana sin medición:** más simple, pero no
  refleja el uso real y no permite planes por consumo, que es el
  modelo del SaaS.
- **Otro proveedor (Paddle, Lemon Squeezy):** Stripe Billing Meters es
  el estándar para uso medido y tiene el mejor soporte de meters; el
  diseño (ledger local + envío asíncrono) permite cambiar de proveedor
  sin tocar el conteo.

## Consecuencias

- **Positivo:** el doble cobro por reintento es imposible por diseño
  (idempotency_key); la reconciliación local ↔ Stripe detecta
  cualquier divergencia.
- **Positivo:** el laboratorio no necesita claves ni red: el mock
  registra el uso igual que Stripe.
- **Negativo:** hay que mantener el ledger, el envío y la
  reconciliación; es más código que "llamar a Stripe y listo".
- **Pendiente:** definir las unidades facturables (por llamada, por
  segundo de sandbox, por evento), los precios y el job de
  reconciliación en la fase de SaaS/facturación.
