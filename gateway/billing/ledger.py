"""Ledger local de uso (AgentGuard Prime, Fase 8; ADR-0013/ADR-0044).

Fuente de verdad de la facturación por uso: una tabla SQLite
append-only ``usage_ledger`` (en producción, el mismo esquema en
PostgreSQL, ADR-0009; aquí SQLite es el stand-in documentado, como
el event store de ``retail/store.py``).

Columnas: ``id``, ``tenant``, ``agent_id``, ``meter``, ``quantity``,
``unit_price_cents``, ``occurred_at``, ``idempotency_key`` UNIQUE,
``synced`` (0/1), ``created_at``.

Reglas:

- **Append-only de los hechos de uso**: nunca se hace UPDATE ni
  DELETE sobre ``tenant``/``agent_id``/``meter``/``quantity``/
  ``unit_price_cents``/``occurred_at``/``idempotency_key``. Una
  corrección es una fila nueva con cantidad negativa y su propia
  ``idempotency_key`` (ver :meth:`UsageLedger.record_correction`).
  La única escritura in situ permitida es ``synced`` (metadato de
  sincronización, no un hecho de uso), igual que ``published`` del
  outbox de ``retail/store.py``.
- **Idempotencia**: ``record_usage`` con una ``idempotency_key``
  que ya existe devuelve la fila guardada sin crear otra. Un
  reintento nunca cobra dos veces.
- **Aislamiento por tenant**: ``get_usage`` y ``totals`` exigen
  ``tenant`` y solo devuelven filas de ese tenant. No hay ninguna
  consulta de uso sin filtro de tenant.
- **El tenant viene del JWT, nunca del cuerpo**: el enganche del
  gateway (``gateway/observe.py``) pasa el tenant de la identidad
  autenticada; este módulo no resuelve tenants.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .pricing import METERS, RETAIL_EVENT, get_price_cents

_SCHEMA = """
CREATE TABLE IF NOT EXISTS usage_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    meter TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    unit_price_cents INTEGER NOT NULL,
    occurred_at TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    synced INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usage_tenant_occurred
    ON usage_ledger (tenant, occurred_at);
CREATE INDEX IF NOT EXISTS idx_usage_synced
    ON usage_ledger (synced);
CREATE INDEX IF NOT EXISTS idx_usage_tenant_meter
    ON usage_ledger (tenant, meter);
"""

_DEFAULT_DIRNAME = "billing-data"
_DEFAULT_FILENAME = "usage.db"


def _utcnow_iso() -> str:
    """Ahora en UTC, ISO 8601."""
    return datetime.now(timezone.utc).isoformat()


def default_db_path() -> Path:
    """Ruta por defecto del ledger: ``<raíz del repo>/billing-data/usage.db``.

    La raíz es el padre del paquete ``gateway``. Se puede cambiar
    con ``AGENTGUARD_BILLING_DB_PATH`` (ver :func:`get_ledger`).
    """
    raw = os.environ.get("AGENTGUARD_BILLING_DB_PATH", "").strip()
    if raw:
        return Path(raw)
    repo_root = Path(__file__).resolve().parent.parent.parent
    return repo_root / _DEFAULT_DIRNAME / _DEFAULT_FILENAME


def _row_to_dict(row: sqlite3.Row) -> dict:
    """Convierte una fila de ``usage_ledger`` en dict."""
    return {
        "id": row["id"],
        "tenant": row["tenant"],
        "agent_id": row["agent_id"],
        "meter": row["meter"],
        "quantity": row["quantity"],
        "unit_price_cents": row["unit_price_cents"],
        "amount_cents": row["quantity"] * row["unit_price_cents"],
        "occurred_at": row["occurred_at"],
        "idempotency_key": row["idempotency_key"],
        "synced": bool(row["synced"]),
        "created_at": row["created_at"],
    }


class UsageLedger:
    """Ledger de uso append-only sobre SQLite (un ledger, todos los tenants)."""

    def __init__(self, path: str | Path | None = None) -> None:
        if path is None:
            self.path: str | Path | None = None
            self._conn = sqlite3.connect(":memory:")
        else:
            self.path = Path(path)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        """Cierra la conexión (útil con archivos; en memoria descarta)."""
        self._conn.close()

    # -- Escritura ------------------------------------------------------

    def record_usage(
        self,
        tenant: str,
        agent_id: str,
        meter: str,
        quantity: int,
        idempotency_key: str,
        *,
        unit_price_cents: int | None = None,
        occurred_at: str | None = None,
    ) -> dict:
        """Registra una unidad de uso y devuelve su fila.

        Si ``idempotency_key`` ya existe, devuelve la fila guardada
        sin duplicar (el reintento es seguro). Valida el meter
        (debe estar en :data:`gateway.billing.pricing.METERS`), que
        ``quantity`` sea un entero distinto de cero (las
        correcciones negativas van por :meth:`record_correction`) y
        que tenant, agent_id e idempotency_key no estén vacíos.
        El precio se congela en la fila: si no se pasa
        ``unit_price_cents``, se usa el vigente de
        :func:`gateway.billing.pricing.get_price_cents`.
        """
        if not tenant or not isinstance(tenant, str):
            raise ValueError("tenant vacío o no es texto")
        if not agent_id or not isinstance(agent_id, str):
            raise ValueError("agent_id vacío o no es texto")
        if meter not in METERS:
            raise ValueError(f"meter desconocido: {meter!r}")
        if (
            not isinstance(quantity, int)
            or isinstance(quantity, bool)
            or quantity == 0
        ):
            raise ValueError(f"quantity debe ser un entero distinto de cero: {quantity!r}")
        if not idempotency_key or not isinstance(idempotency_key, str):
            raise ValueError("idempotency_key vacía o no es texto")
        price = (
            get_price_cents(meter)
            if unit_price_cents is None
            else unit_price_cents
        )
        if not isinstance(price, int) or isinstance(price, bool) or price < 0:
            raise ValueError(f"unit_price_cents inválido: {price!r}")
        now = _utcnow_iso()
        occurred = occurred_at or now
        with self._conn:
            existing = self._conn.execute(
                "SELECT * FROM usage_ledger WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return _row_to_dict(existing)
            cursor = self._conn.execute(
                "INSERT INTO usage_ledger (tenant, agent_id, meter,"
                " quantity, unit_price_cents, occurred_at,"
                " idempotency_key, synced, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)",
                (
                    tenant, agent_id, meter, quantity, price,
                    occurred, idempotency_key, now,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM usage_ledger WHERE id = ?",
                (cursor.lastrowid,),
            ).fetchone()
            return _row_to_dict(row)

    def record_correction(
        self,
        tenant: str,
        agent_id: str,
        meter: str,
        quantity: int,
        idempotency_key: str,
        *,
        unit_price_cents: int | None = None,
        occurred_at: str | None = None,
    ) -> dict:
        """Registra una corrección: fila nueva con cantidad negativa.

        No borra ni modifica la fila original: el ledger sigue
        siendo append-only y la corrección queda visible en la
        reconciliación (la suma neta es lo que se factura).
        ``quantity`` debe ser negativa.
        """
        if (
            not isinstance(quantity, int)
            or isinstance(quantity, bool)
            or quantity >= 0
        ):
            raise ValueError(
                f"una corrección lleva cantidad negativa: {quantity!r}"
            )
        return self.record_usage(
            tenant, agent_id, meter, quantity, idempotency_key,
            unit_price_cents=unit_price_cents, occurred_at=occurred_at,
        )

    # -- Lectura (siempre filtrada por tenant) --------------------------

    def get_usage(
        self,
        tenant: str,
        *,
        meter: str | None = None,
        agent_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 1000,
    ) -> list[dict]:
        """Uso de UN tenant, en orden de inserción.

        ``tenant`` es obligatorio: nunca se devuelve uso sin
        filtrar por tenant. Filtros opcionales: meter, agent_id y
        ventana ``[since, until)`` sobre ``occurred_at`` (ISO 8601).
        """
        if not tenant or not isinstance(tenant, str):
            raise ValueError("tenant vacío o no es texto")
        if meter is not None and meter not in METERS:
            raise ValueError(f"meter desconocido: {meter!r}")
        query = "SELECT * FROM usage_ledger WHERE tenant = ?"
        params: list[object] = [tenant]
        if meter is not None:
            query += " AND meter = ?"
            params.append(meter)
        if agent_id is not None:
            query += " AND agent_id = ?"
            params.append(agent_id)
        if since is not None:
            query += " AND occurred_at >= ?"
            params.append(since)
        if until is not None:
            query += " AND occurred_at < ?"
            params.append(until)
        query += " ORDER BY id ASC LIMIT ?"
        params.append(limit)
        rows = self._conn.execute(query, params).fetchall()
        return [_row_to_dict(r) for r in rows]

    def totals(
        self, tenant: str, *, meter: str | None = None
    ) -> dict[str, dict[str, int]]:
        """Totales por meter de UN tenant: cantidad e importe en céntimos.

        Las correcciones negativas ya restan: el total es la suma
        neta de las filas (lo que se factura).
        """
        if not tenant or not isinstance(tenant, str):
            raise ValueError("tenant vacío o no es texto")
        if meter is not None and meter not in METERS:
            raise ValueError(f"meter desconocido: {meter!r}")
        query = (
            "SELECT meter, SUM(quantity) AS qty,"
            " SUM(quantity * unit_price_cents) AS amount"
            " FROM usage_ledger WHERE tenant = ?"
        )
        params: list[object] = [tenant]
        if meter is not None:
            query += " AND meter = ?"
            params.append(meter)
        query += " GROUP BY meter"
        out: dict[str, dict[str, int]] = {}
        for row in self._conn.execute(query, params).fetchall():
            out[row["meter"]] = {
                "quantity": int(row["qty"] or 0),
                "amount_cents": int(row["amount"] or 0),
            }
        return out

    def unsynced(self, limit: int = 100) -> list[dict]:
        """Filas aún no enviadas al sink de Stripe (``synced = 0``).

        Sin filtro de tenant a propósito: el sync es un job
        global que recorre todos los tenants; cada fila lleva su
        tenant y el sink lo registra por tenant.
        """
        rows = self._conn.execute(
            "SELECT * FROM usage_ledger WHERE synced = 0"
            " ORDER BY id ASC LIMIT ?",
            (limit,),
        ).fetchall()
        return [_row_to_dict(r) for r in rows]

    def mark_synced(self, ids: list[int]) -> None:
        """Marca filas como sincronizadas (metadato, no hecho de uso).

        Es la única escritura in situ del ledger: ``synced`` no es
        un hecho facturable, es el estado del envío, igual que
        ``published`` del outbox de ``retail/store.py``. Nunca toca
        cantidad, precio, tenant ni meter.
        """
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        with self._conn:
            self._conn.execute(
                f"UPDATE usage_ledger SET synced = 1"
                f" WHERE id IN ({placeholders})",
                (*ids,),
            )

    def count(self, tenant: str | None = None) -> int:
        """Número de filas del ledger (de un tenant, o de todos)."""
        if tenant is None:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM usage_ledger"
            ).fetchone()
        else:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM usage_ledger WHERE tenant = ?",
                (tenant,),
            ).fetchone()
        return int(row["n"])

    def tenants(self) -> list[str]:
        """Tenants con al menos una fila en el ledger.

        Solo lo usa el job global de sincronización/reconciliación
        para enumerar los tenants que conoce; las consultas de uso
        (``get_usage``/``totals``) siguen filtrando por tenant.
        """
        rows = self._conn.execute(
            "SELECT DISTINCT tenant FROM usage_ledger ORDER BY tenant ASC"
        ).fetchall()
        return [r["tenant"] for r in rows]


# -- Acceso global (como el ledger de auditoría) ------------------------

_ledger: UsageLedger | None = None
_ledger_path: str | None = None


def get_ledger(path: str | Path | None = None) -> UsageLedger:
    """El ledger de uso (singleton por ruta; se crea si no existe).

    Sin ``path`` usa ``AGENTGUARD_BILLING_DB_PATH`` o la ruta por
    defecto ``<raíz del repo>/billing-data/usage.db``. En tests se
    pasa un ``tmp_path`` explícito (o ``:memory:`` vía
    ``UsageLedger()`` directo).
    """
    global _ledger, _ledger_path
    resolved = str(Path(path) if path is not None else default_db_path())
    if _ledger is None or _ledger_path != resolved:
        if _ledger is not None:
            try:
                _ledger.close()
            except Exception:  # noqa: BLE001 - ver _reset_ledger_cache
                pass
        _ledger = UsageLedger(resolved)
        _ledger_path = resolved
    return _ledger


def _reset_ledger_cache() -> None:
    """Olvida el ledger cacheado (solo para tests)."""
    global _ledger, _ledger_path
    if _ledger is not None:
        try:
            _ledger.close()
        except Exception:  # noqa: BLE001 - el cierre en tests nunca rompe nada
            pass
    _ledger = None
    _ledger_path = None


def record_retail_event(
    ledger: UsageLedger,
    tenant: str,
    agent_id: str,
    event_id: str,
    *,
    event_type: str = "retail_event",
    occurred_at: str | None = None,
) -> dict:
    """Registra 1 ``retail_event`` por cada evento retail publicado.

    La ``idempotency_key`` deriva de ``(tenant, event_id)``:
    republicar el mismo evento no lo cobra dos veces. ``event_type``
    es solo informativo (queda fuera de la fila; el meter siempre
    es ``retail_event``).
    """
    if not event_id or not isinstance(event_id, str):
        raise ValueError("event_id vacío o no es texto")
    key = f"usage:{tenant}:{event_id}:{RETAIL_EVENT}"
    return ledger.record_usage(
        tenant, agent_id, RETAIL_EVENT, 1, key, occurred_at=occurred_at
    )
