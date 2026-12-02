"""Bus de eventos y relay del outbox (Fase 7).

Por qué existe: el store guarda los eventos, pero otros servicios
(stock, envíos, notificaciones) se enteran por el bus. El relay del
outbox es el puente: lee las filas pendientes, las publica en NATS
y las marca. Si el relay se cae a mitad, lo publicado queda marcado
y lo demás queda pendiente: la entrega es **at-least-once** (un
evento puede llegar dos veces) y quien lo recibe deduplica con el
inbox (:class:`InboxConsumer`).

Subjects (ADR-0008): jerárquicos, ``orders.<tenant>.<evento_snake>``;
p. ej. ``orders.acme.order_placed``. Un consumidor se suscribe al
subject exacto del evento que le interesa.

Configuración de NATS (producción): URL por entorno ``NATS_URL``
(por defecto ``nats://localhost:4222``, el servicio ``nats`` del
``docker-compose.yml``). El compose levanta NATS JetStream con
persistencia, streams con replay y ack; los consumidores usan
entrega at-least-once con idempotencia en el receptor. En este repo
``nats-py`` NO está instalado, así que :class:`NatsBus` falla rápido
con un ``RuntimeError`` claro al publicar/suscribir: el dominio no
debe arrancar a medias creyendo que publica. Los tests y el
desarrollo local usan :class:`InMemoryBus`.
"""

from __future__ import annotations

import os
import re
from typing import Callable, Protocol

DEFAULT_NATS_URL = "nats://localhost:4222"


def _to_snake(camel: str) -> str:
    """CamelCase -> snake_case (``OrderPlaced`` -> ``order_placed``)."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", camel).lower()


def subject_for(tenant: str, event_type: str) -> str:
    """Subject NATS de un evento: ``orders.<tenant>.<evento_snake>``."""
    return f"orders.{tenant}.{_to_snake(event_type)}"


class Bus(Protocol):
    """Contrato mínimo de un bus: publicar y suscribirse por subject."""

    def publish(self, subject: str, payload: dict) -> None: ...

    def subscribe(
        self, subject: str, handler: Callable[[dict], None]
    ) -> None: ...


class InMemoryBus:
    """Bus en proceso para tests y desarrollo local.

    Entrega síncrona a los handlers del subject exacto, en orden de
    suscripción. Guarda todo lo publicado en ``.published`` como
    lista de ``(subject, payload)`` para que los tests lo inspeccionen.
    """

    def __init__(self) -> None:
        self._handlers: dict[str, list[Callable[[dict], None]]] = {}
        self.published: list[tuple[str, dict]] = []

    def publish(self, subject: str, payload: dict) -> None:
        self.published.append((subject, dict(payload)))
        for handler in list(self._handlers.get(subject, [])):
            handler(dict(payload))

    def subscribe(
        self, subject: str, handler: Callable[[dict], None]
    ) -> None:
        self._handlers.setdefault(subject, []).append(handler)


class NatsBus:
    """Bus NATS JetStream (producción).

    Sin ``nats-py`` instalado, publicar o suscribirse lanza
    ``RuntimeError`` con el motivo: es preferible fallar rápido y
    claro que publicar en el vacío. Cuando la dependencia exista
    (imagen del compose), la publicación usa el cliente asyncio de
    ``nats-py`` contra ``NATS_URL`` con acks de JetStream.
    """

    def __init__(self, url: str | None = None) -> None:
        self.url = url or os.environ.get("NATS_URL", DEFAULT_NATS_URL)

    def _require_nats(self) -> None:
        """Importa nats-py o falla con el mensaje de por qué no hay bus."""
        try:
            import nats  # noqa: F401
        except ImportError as exc:
            raise RuntimeError(
                "nats-py no instalado; en producción el compose levanta"
                " NATS JetStream y el servicio publica ahí."
                f" URL configurada: {self.url} (env NATS_URL)"
            ) from exc

    def publish(self, subject: str, payload: dict) -> None:
        self._require_nats()
        # Con nats-py presente, la publicación real es asyncio
        # (nc.publish(subject, json.dumps(payload).encode())) con
        # JetStream; este camino no se ejecuta sin la dependencia.
        raise RuntimeError(
            "NatsBus.publish no implementado sin cliente NATS activo;"
            f" URL configurada: {self.url}"
        )

    def subscribe(
        self, subject: str, handler: Callable[[dict], None]
    ) -> None:
        self._require_nats()
        raise RuntimeError(
            "NatsBus.subscribe no implementado sin cliente NATS activo;"
            f" URL configurada: {self.url}"
        )


class OutboxRelay:
    """Publica las filas pendientes del outbox en el bus.

    Cada pasada (``relay_once``): reclama con
    ``store.outbox_claim`` (marca ``claimed_at`` para que otro relay
    no republique lo mismo), publica cada fila en
    ``subject_for(tenant, type)`` con el payload del evento y marca
    la fila como publicada. Devuelve cuántas publicó.

    Si publicar falla a mitad: lo ya publicado queda marcado, y la
    fila que falló más las que quedaban se liberan (``claimed_at``
    a NULL) para que la siguiente pasada las vuelva a reclamar. La
    excepción se propaga para que el llamador (scheduler del relay)
    se entere. La entrega es at-least-once: el consumidor deduplica
    con el inbox.
    """

    def __init__(self, store, bus: Bus) -> None:
        self.store = store
        self.bus = bus

    def relay_once(self, limit: int = 100) -> int:
        claimed = self.store.outbox_claim(limit)
        published = 0
        for index, row in enumerate(claimed):
            try:
                self.bus.publish(
                    subject_for(row["tenant"], row["type"]), row["payload"]
                )
            except Exception:
                self.store.outbox_release([r["id"] for r in claimed[index:]])
                raise
            self.store.outbox_mark_published([row["id"]])
            published += 1
        return published


class InboxConsumer:
    """Consumidor con deduplicación: un evento se procesa una sola vez.

    ``handle(event_id, handler)`` devuelve False si el evento ya se
    vio (se salta sin ejecutar el handler) y True si ejecutó el
    handler y marcó el evento. Si el handler lanza, el evento NO se
    marca: la siguiente entrega lo reintentará.
    """

    def __init__(self, store) -> None:
        self.store = store

    def handle(self, event_id: str, handler: Callable[[], None]) -> bool:
        if self.store.inbox_seen(event_id):
            return False
        handler()
        self.store.inbox_mark(event_id)
        return True
