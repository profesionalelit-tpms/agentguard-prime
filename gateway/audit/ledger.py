"""Ledger de auditoría con hash encadenado (AgentGuard Prime, Fase 5).

Un archivo JSONL por tenant dentro de ``AGENTGUARD_AUDIT_DIR`` (por
defecto ``<raíz del repo>/audit-data``; en compose
``/var/lib/agentguard/audit``). Cada línea es una entrada de auditoría
o una firma de lote.

Entrada (JSON por línea)::

    {"seq": 1, "timestamp": "...", "tenant": "...", "agent_id": "...",
     "action": "tools/call", "decision": "allowed_observed",
     "reason": "...", "trace_id": "...",
     "prev_hash": "GENESIS", "hash": "<hex>"}

El hash canónico es el SHA-256 del JSON de la entrada SIN el campo
``hash``, con claves ordenadas, separadores ``(",", ":")`` y
``ensure_ascii=False`` en UTF-8. ``prev_hash`` es el ``hash`` de la
entrada anterior, o ``"GENESIS"`` para ``seq == 1``.

Cada ``batch_size`` entradas (por defecto 10, env
``AGENTGUARD_AUDIT_BATCH_SIZE``, mínimo 1) se añade una línea de firma
de lote Ed25519. La firma NO forma parte de la cadena: no lleva el
encadenado ni afecta a ``prev_hash``.

Concurrencia: el gateway es asíncrono, así que cada append se protege
con un lock por tenant y escribe de forma síncrona. Si un append falla
por E/S (p. ej. disco), no se lanza la excepción: se registra el error
en el log y se devuelve ``None``. Un archivo corrupto al leer el último
``seq`` es otra cosa: ahí sí se lanza una excepción clara, porque
inventar un ``seq`` rompería la cadena.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from .keys import get_signing_key, key_id

logger = logging.getLogger(__name__)

# Raíz del repo: el archivo vive en gateway/audit/, así que la raíz
# es el tercer padre (gateway/audit -> gateway -> raíz). Antes era
# parent.parent y resolvía a gateway/, con lo que el dir por defecto
# caía en gateway/audit-data en vez de <raíz del repo>/audit-data.
_REPO_ROOT = Path(__file__).resolve().parents[2]

# Nombre por defecto del directorio de auditoría.
DEFAULT_AUDIT_DIRNAME = "audit-data"

# Tamaño de lote por defecto para las firmas.
DEFAULT_BATCH_SIZE = 10

# prev_hash de la primera entrada de la cadena.
GENESIS_PREV_HASH = "GENESIS"

# Tipo de las líneas de firma de lote (no forman parte de la cadena).
BATCH_SIGNATURE_TYPE = "batch_signature"


def _default_audit_dir() -> Path:
    """Directorio de auditoría, configurable por entorno."""
    env = os.environ.get("AGENTGUARD_AUDIT_DIR")
    if env:
        return Path(env)
    return _REPO_ROOT / DEFAULT_AUDIT_DIRNAME


def _batch_size_from_env() -> int:
    """Tamaño de lote desde el entorno (por defecto 10, mínimo 1)."""
    raw = os.environ.get("AGENTGUARD_AUDIT_BATCH_SIZE")
    if raw is None:
        return DEFAULT_BATCH_SIZE
    try:
        size = int(raw)
    except ValueError:
        logger.warning(
            "AGENTGUARD_AUDIT_BATCH_SIZE=%r no es un entero; se usa %d",
            raw,
            DEFAULT_BATCH_SIZE,
        )
        return DEFAULT_BATCH_SIZE
    if size < 1:
        logger.warning(
            "AGENTGUARD_AUDIT_BATCH_SIZE=%d menor que 1; se usa 1", size
        )
        return 1
    return size


def canonical_json(entry_sin_hash: dict) -> bytes:
    """JSON canónico de una entrada sin el campo ``hash``.

    Claves ordenadas, separadores ``(",", ":")``, ``ensure_ascii=False``,
    codificado en UTF-8. Es la base del hash de la cadena y de lo que
    firman las líneas de lote.
    """
    return json.dumps(
        entry_sin_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _entry_hash(entry_sin_hash: dict) -> str:
    """SHA-256 en hex del JSON canónico de una entrada sin ``hash``."""
    return hashlib.sha256(canonical_json(entry_sin_hash)).hexdigest()


def _validate_tenant(tenant: str) -> None:
    """Rechaza nombres de tenant que no puedan ser un nombre de archivo seguro."""
    if not tenant or tenant in {".", ".."} or "/" in tenant or "\\" in tenant:
        raise ValueError(f"Nombre de tenant no válido: {tenant!r}")


class AuditLedger:
    """Ledger de auditoría append-only con hash encadenado, un archivo por tenant."""

    def __init__(
        self,
        audit_dir: str | Path | None = None,
        batch_size: int | None = None,
    ) -> None:
        self.audit_dir = (
            Path(audit_dir) if audit_dir is not None else _default_audit_dir()
        )
        self.batch_size = (
            batch_size if batch_size is not None else _batch_size_from_env()
        )
        if self.batch_size < 1:
            self.batch_size = 1
        # Lock por tenant, creado bajo _locks_lock.
        self._locks: dict[str, threading.Lock] = {}
        self._locks_lock = threading.Lock()
        # Cache de la última entrada por tenant (Fase 10, ADR-0051):
        # (tamaño del fichero, última entrada). Sin ella cada append
        # releía y reparseaba el fichero entero (O(n) por append,
        # O(n²) en total; ~15 ms por append con 1.200 entradas). La
        # cache solo es válida si el tamaño no cambió: cualquier
        # escritor externo la invalida y se relee entero como antes.
        # Se consulta y actualiza siempre bajo el lock del tenant.
        self._last_entry_cache: dict[str, tuple[int, dict | None]] = {}

    def _lock_for(self, tenant: str) -> threading.Lock:
        """Lock exclusivo del tenant (lo crea si no existe)."""
        with self._locks_lock:
            lock = self._locks.get(tenant)
            if lock is None:
                lock = threading.Lock()
                self._locks[tenant] = lock
            return lock

    def _path(self, tenant: str) -> Path:
        """Ruta del archivo JSONL de un tenant."""
        _validate_tenant(tenant)
        return self.audit_dir / f"{tenant}.jsonl"

    def _parse_file(self, tenant: str) -> list[dict]:
        """Parsea todas las líneas del archivo del tenant.

        Devuelve [] si el archivo no existe. Lanza ValueError con un
        mensaje claro si alguna línea está corrupta: un ledger no puede
        inventarse el contenido que no puede leer.
        """
        path = self._path(tenant)
        if not path.is_file():
            return []
        objects: list[dict] = []
        for lineno, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Archivo de auditoría corrupto: {path} línea {lineno}: "
                    f"JSON inválido ({exc})"
                ) from exc
            if not isinstance(obj, dict):
                raise ValueError(
                    f"Archivo de auditoría corrupto: {path} línea {lineno}: "
                    "no es un objeto JSON"
                )
            objects.append(obj)
        return objects

    def _last_entry(self, tenant: str) -> dict | None:
        """Última entrada de auditoría (ignora las líneas de firma de lote)."""
        for obj in reversed(self._parse_file(tenant)):
            if obj.get("type") == BATCH_SIGNATURE_TYPE:
                continue
            if "seq" not in obj or "hash" not in obj:
                raise ValueError(
                    f"Archivo de auditoría corrupto: {self._path(tenant)}: "
                    f"una entrada no tiene 'seq' o 'hash': {obj!r}"
                )
            return obj
        return None

    def last_seq(self, tenant: str) -> int:
        """Último seq persistido del tenant (0 si no hay entradas)."""
        last = self._last_entry(tenant)
        return int(last["seq"]) if last is not None else 0

    def read_entries(self, tenant: str) -> list[dict]:
        """Todas las entradas del tenant, en orden, sin las firmas de lote."""
        return [
            obj
            for obj in self._parse_file(tenant)
            if obj.get("type") != BATCH_SIGNATURE_TYPE
        ]

    def _batch_signature(self, tenant: str, last_entry: dict) -> dict:
        """Línea de firma de lote para las últimas ``batch_size`` entradas.

        Firma Ed25519 sobre ``bytes.fromhex(batch_hash)``, donde
        ``batch_hash`` es el hash de la última entrada del lote. No forma
        parte de la cadena ni afecta a ``prev_hash``.
        """
        private_key = get_signing_key(tenant)
        batch_hash = last_entry["hash"]
        signature = base64.b64encode(
            private_key.sign(bytes.fromhex(batch_hash))
        ).decode("ascii")
        return {
            "type": BATCH_SIGNATURE_TYPE,
            "tenant": tenant,
            "seq": last_entry["seq"],
            "batch_hash": batch_hash,
            "signature": signature,
            "key_id": key_id(private_key.public_key()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _last_entry_cached(self, tenant: str) -> tuple[dict | None, int]:
        """Última entrada y tamaño del fichero en ese momento.

        Vía rápida O(1) para el append: si el fichero tiene el mismo
        tamaño que cuando se cacheó la última entrada, nadie ha
        escrito desde entonces y la cache es válida. Si el tamaño
        difiere (otro escritor, borrado, o primera vez), se relee el
        fichero entero como antes (``_last_entry``) y se actualiza
        la cache. Siempre bajo el lock del tenant, así que un append
        concurrente del mismo proceso no puede dejarla desfasada.
        Un fichero corrupto sigue lanzando ValueError como antes.
        """
        path = self._path(tenant)
        try:
            size = path.stat().st_size
        except OSError:
            size = -1
        cached = self._last_entry_cache.get(tenant)
        if cached is not None and cached[0] == size:
            return cached[1], size
        last = self._last_entry(tenant)
        self._last_entry_cache[tenant] = (size, last)
        return last, size

    def _build_entry(
        self,
        tenant: str,
        agent_id: str,
        action: str,
        decision: str,
        reason: str,
        trace_id: str,
        seq: int,
        prev_hash: str,
    ) -> dict:
        """Una entrada con su hash, sin escribirla todavía."""
        entry = {
            "seq": seq,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tenant": tenant,
            "agent_id": agent_id,
            "action": action,
            "decision": decision,
            "reason": reason,
            "trace_id": trace_id,
            "prev_hash": prev_hash,
        }
        entry["hash"] = _entry_hash(entry)
        return entry

    def append(
        self,
        tenant: str,
        agent_id: str,
        action: str,
        decision: str,
        reason: str = "",
        trace_id: str = "",
    ) -> dict | None:
        """Añade una entrada al ledger del tenant y la devuelve.

        Devuelve ``None`` (sin lanzar) si el append falla por E/S. Si el
        archivo está corrupto al leer el último ``seq``, lanza ValueError:
        no se puede asignar un ``seq`` fiable sobre una cadena rota.

        Rendimiento (Fase 10, ADR-0051): la última entrada se toma de
        la cache O(1) de ``_last_entry_cached`` en vez de releer el
        fichero entero; justo antes de escribir se revalida el tamaño
        por si otro escritor tocó el fichero fuera del lock, y en ese
        caso se relee y se reconstruye la entrada sobre la cadena
        real. El lock por tenant sigue serializando los appends del
        mismo tenant (la cadena seq/hash lo exige), pero la sección
        crítica ya es solo hash + escritura (~0,5 ms), no la relectura.
        """
        _validate_tenant(tenant)
        with self._lock_for(tenant):
            last, size = self._last_entry_cached(tenant)
            seq = (int(last["seq"]) if last is not None else 0) + 1
            prev_hash = last["hash"] if last is not None else GENESIS_PREV_HASH
            entry = self._build_entry(
                tenant, agent_id, action, decision, reason, trace_id,
                seq, prev_hash,
            )
            path = self._path(tenant)
            # Revalidar justo antes de escribir: si el fichero cambió
            # desde que leímos la última entrada (otro escritor fuera
            # del lock), releer y reconstruir sobre la cadena real.
            try:
                current_size = path.stat().st_size
            except OSError:
                current_size = -1
            if current_size != size:
                last = self._last_entry(tenant)
                seq = (int(last["seq"]) if last is not None else 0) + 1
                prev_hash = (
                    last["hash"] if last is not None else GENESIS_PREV_HASH
                )
                entry = self._build_entry(
                    tenant, agent_id, action, decision, reason, trace_id,
                    seq, prev_hash,
                )
            # La firma del lote se calcula antes de escribir: si firmar
            # falla, la entrada se escribe igual y solo se registra el
            # error (la auditoría no debe romper la petición).
            signature_line: str | None = None
            if seq % self.batch_size == 0:
                try:
                    signature_line = json.dumps(
                        self._batch_signature(tenant, entry),
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )
                except Exception as exc:  # noqa: BLE001 - firmar no debe romper el append
                    logger.error(
                        "No se pudo firmar el lote del tenant %s (seq %d): %s",
                        tenant,
                        seq,
                        exc,
                    )
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("a", encoding="utf-8") as fh:
                    fh.write(
                        json.dumps(
                            entry,
                            sort_keys=True,
                            separators=(",", ":"),
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
                    if signature_line is not None:
                        fh.write(signature_line + "\n")
                try:
                    new_size = path.stat().st_size
                except OSError:
                    new_size = -1
                self._last_entry_cache[tenant] = (new_size, entry)
            except OSError as exc:
                logger.error(
                    "No se pudo escribir en el ledger de auditoría (%s): %s",
                    path,
                    exc,
                )
                return None
            return entry

    def verify_chain(self, tenant: str) -> list[str]:
        """Verifica la cadena del tenant y devuelve la lista de errores.

        Recomputa cada hash, comprueba cada ``prev_hash`` contra el hash
        de la entrada anterior y exige la secuencia 1..n sin huecos. Una
        lista vacía significa que la cadena está bien. Un tenant sin
        archivo no tiene errores: no hay cadena que verificar.
        """
        errors: list[str] = []
        path = self._path(tenant)
        if not path.is_file():
            return errors
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            return [f"No se pudo leer el archivo de auditoría {path}: {exc}"]
        prev_hash = GENESIS_PREV_HASH
        expected_seq = 1
        for lineno, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                errors.append(f"Línea {lineno}: JSON inválido")
                continue
            if not isinstance(obj, dict):
                errors.append(f"Línea {lineno}: no es un objeto JSON")
                continue
            if obj.get("type") == BATCH_SIGNATURE_TYPE:
                continue
            seq = obj.get("seq")
            if not isinstance(seq, int):
                errors.append(f"Línea {lineno}: seq no válido: {seq!r}")
                continue
            if seq != expected_seq:
                errors.append(
                    f"Línea {lineno}: seq {seq}, se esperaba {expected_seq}"
                )
            expected_seq = seq + 1
            if obj.get("prev_hash") != prev_hash:
                errors.append(
                    f"Línea {lineno} (seq {seq}): prev_hash no coincide con "
                    "el hash de la entrada anterior"
                )
            stored_hash = obj.get("hash")
            body = {k: v for k, v in obj.items() if k != "hash"}
            if stored_hash != _entry_hash(body):
                errors.append(
                    f"Línea {lineno} (seq {seq}): el hash no coincide con "
                    "el contenido de la entrada"
                )
            # El eslabón de la cadena es el hash guardado, no el
            # recomputado: así una entrada manipulada solo suma su propio
            # error y no arrastra falsos errores a las siguientes.
            if isinstance(stored_hash, str):
                prev_hash = stored_hash
        return errors
