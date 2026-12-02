"""Orquestador de saga durable para pedidos retail (AgentGuard Prime, Fase 7).

Por qué existe: un pedido toca stock, cobro, confirmación, envío y
aviso al cliente, y cada uno puede fallar a mitad. La saga ejecuta
esos pasos en orden y, si uno falla, deshace los ya completados en
orden inverso (LIFO). El estado de la saga vive en el store
(``save_saga``/``load_saga``), así que si el proceso se cae, una
nueva instancia del orquestador retoma donde quedó sin re-ejecutar
los pasos ya completados (:meth:`SagaOrchestrator.resume_all`).

Reglas que este módulo garantiza:

1. **Persistir antes de ejecutar.** Antes de cada paso se guarda el
   estado con ``current_step`` fijado y ``attempts`` incrementado.
   Si el proceso muere dentro del paso, la reanudación sabe dónde
   estaba y no repite lo ya completado.
2. **Pasos y compensaciones idempotentes.** Cada servicio comprueba
   el estado actual del pedido antes de actuar (si el efecto ya
   ocurrió, no hace nada) y appendea con claves de idempotencia
   deterministas (``order:<id>:<paso>``): re-ejecutar un paso no
   duplica eventos ni efectos.
3. **El paso que falla no se reintenta dentro de la saga.** Una
   saga no es un bucle de reintentos: si un paso falla, se
   compensa. El reintento de cobro, por ejemplo, es a nivel de
   servicio (``charge`` acepta cobrar desde ``payment_failed``) o
   de una saga nueva, no del orquestador.
4. **Fallar cerrado.** Si una compensación falla, la saga queda en
   ``failed`` sin seguir deshaciendo a medias (p. ej. no se
   reembolsa un pedido confirmado que no se pudo cancelar: el
   dinero no se mueve sin el resto de la deshecha). Si el envío ya
   salió, la saga queda en ``needs_manual_review`` y la
   compensación se detiene: reembolsar un pedido en camino sería
   peor que pedirle a un humano que decida.

Decisiones de diseño (donde el dominio obliga a elegir):

- **Fallo de cobro -> pedido en ``payment_failed``, no cancelado.**
  ``charge`` registra el ``PaymentFailed`` y luego lanza
  ``PaymentError``; la única compensación que corre es
  ``release_stock``. El pedido queda en ``payment_failed`` con el
  stock liberado: es el estado diseñado para reintentar el cobro
  (``charge`` lo permite) y la saga queda ``compensated``.
- **``PaymentRefunded`` es un tipo nuevo** (``retail/events.py``).
  Reutilizar ``PaymentFailed`` con reason "refund" corrompería el
  estado: agregado y proyección plegarían el reembolso como un
  pago fallido y un pedido pagado pasaría a ``payment_failed``.
  ``PaymentRefunded`` no toca el estado del pedido; solo queda en
  el historial como constancia del reembolso.
- **El pedido confirmado no se puede cancelar.** El agregado solo
  permite ``cancel`` desde ``created``/``stock_reserved``/
  ``payment_failed`` (los tests del agregado lo fijan). Con los
  servicios reales, una saga que falla en ``ship_order`` tras
  confirmar termina en ``failed``: ``cancel_order`` lanza
  ``SagaError`` y la compensación se detiene antes del reembolso.
  El orden LIFO de las compensaciones sí se verifica con
  servicios de mentira (registro de llamadas).
- **La proyección de stock lee el agregado del pedido.** Cada
  movimiento se appendea dos veces (evento del pedido + espejo
  por SKU en ``stock:<sku>``); ``StockProjection`` cuenta solo el
  del pedido (ver su docstring). El commit del envío necesita un
  evento en el pedido, así que ``ship_order`` appendea además un
  ``StockCommitted`` en el agregado del pedido: sin él, el envío
  no descontaría el reservado.
- **El bus se recibe pero no se publica desde aquí.** Los eventos
  de saga van al store y de ahí al outbox; quien publica es
  ``OutboxRelay``. Publicar también desde el orquestador
  duplicaría la entrega. El bus queda cableado para la siguiente
  oleada (retail-mcp).
"""

from __future__ import annotations

import copy
import uuid

from .aggregate import OrderAggregate
from .events import (
    PAYMENT_RECEIVED,
    PAYMENT_REFUNDED,
    SAGA_COMPENSATED,
    SAGA_STARTED,
    SAGA_STEP_COMPLETED,
    STOCK_COMMITTED,
    STOCK_RELEASED,
    STOCK_RESERVED,
    utcnow_iso,
)
from .projections import StockProjection

# Estados finales de una saga (ninguno admite más pasos).
TERMINAL_STATUSES = frozenset(
    {"completed", "compensated", "failed", "needs_manual_review"}
)


class SagaError(Exception):
    """Error de saga: un paso o una compensación no se pudo ejecutar."""


class PaymentError(SagaError):
    """El cobro fue rechazado (subclase de :class:`SagaError`)."""


class RetailSagaServices:
    """Servicios por defecto del dominio para la saga de pedidos.

    Cada método recibe el dict del pedido (``order_id``, ``items``,
    ``total_cents``, ``fail_payment``) y recarga el agregado desde
    el store antes de actuar: el log manda, no el dict. Todos son
    idempotentes (volver a llamarlos no duplica el efecto) y
    appendean con claves de idempotencia deterministas por pedido
    y paso.
    """

    def __init__(self, store, tenant: str = "acme") -> None:
        self.store = store
        self.tenant = tenant

    # -- Utilidades -----------------------------------------------------

    def _load(self, order: dict) -> OrderAggregate:
        """Agregado del pedido recargado desde el store."""
        return OrderAggregate.load_with_snapshot(self.store, order["order_id"])

    def _append(self, event, *, idempotency_key: str, expected_seq=None):
        """Appendea un evento generado por el agregado."""
        return self.store.append(
            event.aggregate_id,
            event.type,
            event.data,
            version=event.version,
            idempotency_key=idempotency_key,
            expected_seq=expected_seq,
        )

    @staticmethod
    def _payment_ref(order: dict) -> str:
        return f"PAY-{order['order_id'][:8].upper()}"

    @staticmethod
    def _tracking(order: dict) -> str:
        return f"TRK-{order['order_id'][:8].upper()}"

    def as_dict(self) -> dict:
        """Servicios como el dict que pide :class:`SagaOrchestrator`."""
        return {
            "reserve_stock": self.reserve_stock,
            "charge": self.charge,
            "confirm_order": self.confirm_order,
            "ship_order": self.ship_order,
            "notify_customer": self.notify_customer,
            "release_stock": self.release_stock,
            "refund": self.refund,
            "cancel_order": self.cancel_order,
            "cancel_shipment": self.cancel_shipment,
        }

    # -- Pasos ----------------------------------------------------------

    def reserve_stock(self, order: dict) -> None:
        """Reserva el stock del pedido (created -> stock_reserved).

        Comprueba disponibilidad en la proyección antes de tocar
        nada; si falta stock, lanza ``SagaError("stock
        insuficiente")`` sin appendear. Un solo commit
        (``append_many``): el evento del agregado + un
        ``StockReserved`` por SKU.
        """
        agg = self._load(order)
        if agg.status == "stock_reserved":
            return  # ya reservado: idempotente
        if agg.status != "created":
            raise SagaError(
                "no se puede reservar stock de un pedido en estado"
                f" {agg.status!r}"
            )
        projection = StockProjection()
        projection.rebuild(self.store)
        for item in agg.items:
            level = projection.get(item["sku"])
            if level is None or level["available"] < item["qty"]:
                raise SagaError("stock insuficiente")
        event = agg.reserve_stock()
        order_id = order["order_id"]
        items = [
            {
                "aggregate_id": event.aggregate_id,
                "type": event.type,
                "data": event.data,
                "version": event.version,
                "idempotency_key": f"order:{order_id}:reserve",
                "expected_seq": agg.seq,
            }
        ]
        for item in agg.items:
            items.append(
                {
                    "aggregate_id": f"stock:{item['sku']}",
                    "type": STOCK_RESERVED,
                    "data": {
                        "order_id": order_id,
                        "sku": item["sku"],
                        "qty": item["qty"],
                    },
                    "idempotency_key": f"order:{order_id}:reserve:{item['sku']}",
                }
            )
        self.store.append_many(items)

    def charge(self, order: dict) -> None:
        """Cobra el pedido (mock; stock_reserved/payment_failed -> paid).

        Si ``order["fail_payment"]`` es True, registra el
        ``PaymentFailed`` y lanza :class:`PaymentError`. El reintento
        tras ``payment_failed`` funciona: con el flag apagado, cobra
        desde ese estado. Si ya está pagado, no hace nada.
        """
        agg = self._load(order)
        if agg.status == "paid":
            return  # ya cobrado: idempotente
        fail = bool(order.get("fail_payment"))
        order_id = order["order_id"]
        if agg.status == "payment_failed":
            if fail:
                raise PaymentError("pago rechazado")
            self._append(
                agg.receive_payment(self._payment_ref(order)),
                idempotency_key=f"order:{order_id}:payment",
                expected_seq=agg.seq,
            )
            return
        if agg.status != "stock_reserved":
            raise SagaError(
                "no se puede cobrar un pedido en estado" f" {agg.status!r}"
            )
        if fail:
            self._append(
                agg.fail_payment("pago rechazado"),
                idempotency_key=f"order:{order_id}:payment_failed",
                expected_seq=agg.seq,
            )
            raise PaymentError("pago rechazado")
        self._append(
            agg.receive_payment(self._payment_ref(order)),
            idempotency_key=f"order:{order_id}:payment",
            expected_seq=agg.seq,
        )

    def confirm_order(self, order: dict) -> None:
        """Confirma el pedido pagado (paid -> confirmed)."""
        agg = self._load(order)
        if agg.status == "confirmed":
            return  # ya confirmado: idempotente
        if agg.status != "paid":
            raise SagaError(
                "no se puede confirmar un pedido en estado" f" {agg.status!r}"
            )
        self._append(
            agg.confirm(),
            idempotency_key=f"order:{order['order_id']}:confirm",
            expected_seq=agg.seq,
        )

    def ship_order(self, order: dict) -> str:
        """Envía el pedido (confirmed -> shipped) y devuelve el tracking.

        Un solo commit: el evento de envío + un ``StockCommitted``
        en el agregado del pedido (el que lee la proyección de
        stock) + un ``StockCommitted`` por SKU (libro por SKU).
        """
        agg = self._load(order)
        if agg.status == "shipped":
            return agg.tracking  # ya enviado: idempotente
        if agg.status != "confirmed":
            raise SagaError(
                "no se puede enviar un pedido en estado" f" {agg.status!r}"
            )
        order_id = order["order_id"]
        tracking = self._tracking(order)
        ship_event = agg.ship(tracking)
        sku_items = [
            {"sku": item["sku"], "qty": item["qty"]} for item in agg.items
        ]
        items = [
            {
                "aggregate_id": ship_event.aggregate_id,
                "type": ship_event.type,
                "data": ship_event.data,
                "version": ship_event.version,
                "idempotency_key": f"order:{order_id}:ship",
                "expected_seq": agg.seq,
            },
            {
                # Commit canónico: la proyección de stock lo lee
                # desde el agregado del pedido (ver docstring del
                # módulo). Ocupa el seq siguiente al envío.
                "aggregate_id": order_id,
                "type": STOCK_COMMITTED,
                "data": {"order_id": order_id, "items": sku_items},
                "idempotency_key": f"order:{order_id}:commit",
                "expected_seq": agg.seq + 1,
            },
        ]
        for item in agg.items:
            items.append(
                {
                    "aggregate_id": f"stock:{item['sku']}",
                    "type": STOCK_COMMITTED,
                    "data": {
                        "order_id": order_id,
                        "sku": item["sku"],
                        "qty": item["qty"],
                    },
                    "idempotency_key": f"order:{order_id}:commit:{item['sku']}",
                }
            )
        self.store.append_many(items)
        return tracking

    def notify_customer(self, order: dict) -> None:
        """Avisa al cliente (mock; shipped -> notified)."""
        agg = self._load(order)
        if agg.status == "notified":
            return  # ya avisado: idempotente
        if agg.status != "shipped":
            raise SagaError(
                "no se puede avisar de un pedido en estado" f" {agg.status!r}"
            )
        self._append(
            agg.notify(),
            idempotency_key=f"order:{order['order_id']}:notify",
            expected_seq=agg.seq,
        )

    # -- Compensaciones -------------------------------------------------

    def release_stock(self, order: dict) -> None:
        """Libera la reserva (compensación de ``reserve_stock``).

        Un solo commit: el evento del agregado + un
        ``StockReleased`` por SKU. No hace nada si el pedido ya no
        está en ``stock_reserved`` ni ``payment_failed`` (p. ej. el
        stock ya se confirmó con el envío) o si la liberación ya
        está en el historial: liberar dos veces restaría el
        reservado dos veces.

        Excepción (ADR-0045): un pedido ``paid`` SÍ se puede
        liberar, pero solo si ya hay un ``PaymentRefunded`` en su
        historial. Es el caso de la compensación LIFO de un fallo
        de confirmación: ``refund`` corre antes que
        ``release_stock``, así que cuando llega aquí el reembolso
        ya existe. Un pedido pagado SIN reembolso no se libera
        nunca por programa: sería regalar stock que un cliente ya
        pagó y que aún se puede enviar.
        """
        agg = self._load(order)
        order_id = order["order_id"]
        if agg.status == "paid":
            events = self.store.load(order_id)
            if not any(
                event.type == PAYMENT_REFUNDED for event in events
            ):
                return  # pagado sin reembolso: no se toca el stock
        elif agg.status not in ("stock_reserved", "payment_failed"):
            return
        if any(
            event.type == STOCK_RELEASED
            for event in self.store.load(order_id)
        ):
            return  # ya liberado: idempotente
        event = agg.release_stock("compensacion")
        items = [
            {
                "aggregate_id": event.aggregate_id,
                "type": event.type,
                "data": event.data,
                "version": event.version,
                "idempotency_key": f"order:{order_id}:release",
                "expected_seq": agg.seq,
            }
        ]
        for item in agg.items:
            items.append(
                {
                    "aggregate_id": f"stock:{item['sku']}",
                    "type": STOCK_RELEASED,
                    "data": {
                        "order_id": order_id,
                        "sku": item["sku"],
                        "qty": item["qty"],
                    },
                    "idempotency_key": f"order:{order_id}:release:{item['sku']}",
                }
            )
        self.store.append_many(items)

    def refund(self, order: dict) -> None:
        """Reembolsa el pago (compensación de ``charge``).

        Appendea ``PaymentRefunded``: no cambia el estado del
        pedido, solo deja constancia en el historial. No duplica
        si ya hay un reembolso, y falla si nunca hubo un pago que
        reembolsar.
        """
        order_id = order["order_id"]
        events = self.store.load(order_id)
        if any(event.type == PAYMENT_REFUNDED for event in events):
            return  # ya reembolsado: idempotente
        if not any(event.type == PAYMENT_RECEIVED for event in events):
            raise SagaError("no hay pago que reembolsar")
        agg = OrderAggregate.replay(events)
        self.store.append(
            order_id,
            PAYMENT_REFUNDED,
            {
                "order_id": order_id,
                "payment_ref": agg.payment_ref,
                "amount_cents": agg.total_cents,
                "reason": "compensacion",
            },
            idempotency_key=f"order:{order_id}:refund",
            expected_seq=agg.seq,
        )

    def cancel_order(self, order: dict) -> None:
        """Cancela el pedido (compensación de ``confirm_order``).

        No hace nada si ya está cancelado. Falla si el pedido está
        en un estado no cancelable (``paid``, ``confirmed``,
        ``shipped``, ``notified``): el agregado no permite
        cancelarlo y fingir que se canceló sería mentir sobre el
        resultado de la saga.
        """
        agg = self._load(order)
        if agg.status == "cancelled":
            return  # ya cancelado: idempotente
        if agg.status not in ("created", "stock_reserved", "payment_failed"):
            raise SagaError(
                "no se puede cancelar un pedido en estado" f" {agg.status!r}"
            )
        self._append(
            agg.cancel("compensacion"),
            idempotency_key=f"order:{order['order_id']}:cancel",
            expected_seq=agg.seq,
        )

    def cancel_shipment(self, order: dict) -> bool:
        """Intenta cancelar el envío (compensación de ``ship_order``).

        Best-effort y sin evento: devuelve True si el pedido aún
        no se envió (nada que cancelar) y False si ya está
        ``shipped`` o ``notified`` (un envío en curso no se puede
        descancelar; la saga termina en ``needs_manual_review``).
        """
        agg = self._load(order)
        return agg.status not in ("shipped", "notified")


class SagaOrchestrator:
    """Orquesta la saga de un pedido contra el event store.

    ``services`` es un dict de callables ``{nombre: fn(order)}``
    (o un objeto con ``as_dict()``, como
    :class:`RetailSagaServices`). El bus se recibe para el cableado
    con ``OutboxRelay``; el orquestador no publica directo (ver
    docstring del módulo).
    """

    STEPS = ["reserve_stock", "charge", "confirm_order", "ship_order", "notify_customer"]
    COMPENSATIONS = {
        "reserve_stock": "release_stock",
        "charge": "refund",
        "confirm_order": "cancel_order",
        "ship_order": "cancel_shipment",
    }
    # notify_customer no tiene compensación.

    def __init__(self, store, bus, services, tenant: str = "acme") -> None:
        self.store = store
        self.bus = bus
        if hasattr(services, "as_dict"):
            services = services.as_dict()
        self.services = dict(services)
        missing = (set(self.STEPS) | set(self.COMPENSATIONS.values())) - set(
            self.services
        )
        if missing:
            raise ValueError(
                f"faltan servicios para la saga: {sorted(missing)}"
            )
        self.tenant = tenant

    # -- Inicio ---------------------------------------------------------

    def start(self, order: dict, *, idempotency_key: str | None = None) -> str:
        """Crea el pedido y arranca su saga; devuelve el ``saga_id``.

        Idempotente: con la misma ``idempotency_key`` devuelve la
        saga ya creada (sin duplicar el pedido), y si ya hay una
        saga en curso para el mismo pedido devuelve esa. El pedido
        (``OrderPlaced``) y el ``SagaStarted`` se appendean en un
        solo commit; el estado inicial queda en ``running``.
        """
        order = copy.deepcopy(order)
        order_id = order["order_id"]
        tenant = order.get("tenant") or self.tenant
        order.setdefault("tenant", tenant)
        order.setdefault("fail_payment", False)
        if idempotency_key is not None:
            for entry in self.store.list_sagas():
                if entry["state"].get("idempotency_key") == idempotency_key:
                    return entry["state"]["saga_id"]
        for entry in self.store.list_sagas(status="running"):
            if entry["state"].get("order_id") == order_id:
                return entry["state"]["saga_id"]
        created = OrderAggregate.create(
            order_id, tenant, order["items"], order["total_cents"]
        )
        saga_id = str(uuid.uuid4())
        self.store.append_many(
            [
                {
                    "aggregate_id": created.aggregate_id,
                    "type": created.type,
                    "data": created.data,
                    "version": created.version,
                    "idempotency_key": f"order:{order_id}:placed",
                },
                {
                    "aggregate_id": f"saga:{saga_id}",
                    "type": SAGA_STARTED,
                    "data": {
                        "saga_id": saga_id,
                        "order_id": order_id,
                        "tenant": tenant,
                    },
                    "idempotency_key": f"saga:{saga_id}:started",
                },
            ]
        )
        now = utcnow_iso()
        state = {
            "saga_id": saga_id,
            "tenant": tenant,
            "order_id": order_id,
            "status": "running",
            "current_step": None,
            "completed_steps": [],
            "compensations_done": [],
            "attempts": 0,
            "error": None,
            "failed_step": None,
            "created_at": now,
            "updated_at": now,
            "idempotency_key": idempotency_key,
            "order": order,
        }
        self._save(state)
        return saga_id

    # -- Ejecución ------------------------------------------------------

    def run(self, saga_id: str) -> dict:
        """Ejecuta los pasos pendientes y devuelve el estado final.

        En una saga terminal no hace nada (volver a llamar a
        ``run`` es seguro). Si se cayó a mitad de una compensación,
        retoma la compensación sin reintentar el paso fallido.
        """
        state = self.store.load_saga(saga_id)
        if state is None:
            raise SagaError(f"saga desconocida: {saga_id!r}")
        if state["status"] != "running":
            return copy.deepcopy(state)
        order = state["order"]
        if state.get("failed_step"):
            # Se cayó a mitad de la compensación: seguir
            # compensando, sin reintentar el paso que ya falló.
            return self._compensate(state, order)
        for step in self.STEPS:
            if step in state["completed_steps"]:
                continue
            state["current_step"] = step
            state["attempts"] += 1
            self._save(state)  # persistir ANTES de ejecutar el paso
            try:
                result = self.services[step](order)
            except Exception as exc:  # noqa: BLE001 - el fallo compensa
                state["failed_step"] = step
                state["error"] = f"{step}: {exc}"
                state["current_step"] = None
                self._save(state)
                return self._compensate(state, order)
            step_data = {
                "saga_id": saga_id,
                "order_id": state["order_id"],
                "step": step,
            }
            if step == "ship_order":
                step_data["tracking"] = result
            self.store.append(
                f"saga:{saga_id}",
                SAGA_STEP_COMPLETED,
                step_data,
                idempotency_key=f"saga:{saga_id}:step:{step}",
            )
            state["completed_steps"].append(step)
            state["current_step"] = None
            self._save(state)
        state["status"] = "completed"
        state["error"] = None
        state["failed_step"] = None
        self._save(state)
        return copy.deepcopy(state)

    def resume_all(self) -> list[dict]:
        """Retoma todas las sagas en ``running`` (tras una caída).

        Cada saga continúa desde sus ``completed_steps``: los pasos
        ya hechos no se re-ejecutan. Devuelve los estados finales.
        """
        return [
            self.run(entry["state"]["saga_id"])
            for entry in self.store.list_sagas(status="running")
        ]

    def get(self, saga_id: str) -> dict | None:
        """Estado guardado de una saga, o None si no existe."""
        state = self.store.load_saga(saga_id)
        return copy.deepcopy(state) if state is not None else None

    # -- Compensación ---------------------------------------------------

    def _compensate(self, state: dict, order: dict) -> dict:
        """Deshace en LIFO los pasos completados y fija el estado final."""
        for step in reversed(state["completed_steps"]):
            comp = self.COMPENSATIONS.get(step)
            if comp is None:
                continue  # notify_customer no tiene compensación
            if comp in state["compensations_done"]:
                continue
            try:
                result = self.services[comp](order)
            except Exception as exc:  # noqa: BLE001 - compensación fallida
                state["status"] = "failed"
                state["error"] = (
                    f"compensación {comp} (paso {step}) falló: {exc}"
                    f" | error original: {state.get('error')}"
                )
                state["current_step"] = None
                self._save(state)
                return copy.deepcopy(state)
            if comp == "cancel_shipment" and result is False:
                # El envío ya salió: parar aquí. Reembolsar o
                # liberar stock con el pedido en camino sería peor
                # que dejarlo en manos de un humano.
                state["status"] = "needs_manual_review"
                state["error"] = (
                    f"{state.get('error')} | cancel_shipment: el pedido"
                    " ya está enviado; revisión manual"
                )
                state["current_step"] = None
                self._save(state)
                return copy.deepcopy(state)
            state["compensations_done"].append(comp)
            self._save(state)
        self.store.append(
            f"saga:{state['saga_id']}",
            SAGA_COMPENSATED,
            {
                "saga_id": state["saga_id"],
                "order_id": state["order_id"],
                "failed_step": state.get("failed_step"),
                "compensations": list(state["compensations_done"]),
            },
            idempotency_key=f"saga:{state['saga_id']}:compensated",
        )
        state["status"] = "compensated"
        state["current_step"] = None
        self._save(state)
        return copy.deepcopy(state)

    # -- Persistencia ---------------------------------------------------

    def _save(self, state: dict) -> None:
        state["updated_at"] = utcnow_iso()
        self.store.save_saga(state["saga_id"], state)
        # Métrica de observabilidad (Fase 9, ADR-0049): cada estado
        # persistido cuenta en agentguard_saga_states_total{state}.
        # Import perezoso y tolerante: la saga corre en retail-mcp
        # (módulo `observability` junto a main.py) y en los tests
        # (paquete `gateway.observability`); si ninguno está, la
        # saga sigue igual sin métrica. Nunca lanza.
        _record_saga_state(state.get("status", "unknown"))


# -- Enganche de métricas de saga (Fase 9) ---------------------------------
# Resolución perezosa con caché: el primer _save resuelve el
# registrador disponible y los siguientes lo reutilizan (o None si
# no hay ninguno: la saga no depende de la observabilidad).

_record_saga_state_fn = "unresolved"


def _record_saga_state(status: str) -> None:
    """Cuenta un estado de saga en Prometheus, si hay registrador."""
    global _record_saga_state_fn
    if _record_saga_state_fn == "unresolved":
        _record_saga_state_fn = None
        for dotted in (
            "gateway.observability.metrics",
            "observability",
        ):
            try:
                module = __import__(dotted, fromlist=["record_saga_state"])
                _record_saga_state_fn = module.record_saga_state
                break
            except Exception:  # noqa: BLE001 - sin métricas no pasa nada
                continue
    if _record_saga_state_fn is None:
        return
    try:
        _record_saga_state_fn(status)
    except Exception:  # noqa: BLE001 - las métricas nunca rompen la saga
        pass
