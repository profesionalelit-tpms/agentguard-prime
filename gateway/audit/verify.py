"""Verificador del ledger de auditoría encadenado por hash (Fase 5).

Recalcula la cadena de un tenant desde el génesis, comprueba la
secuencia, verifica las firmas Ed25519 por lotes con la clave pública
de confianza y, si hay anclajes, los comprueba contra Rekor.

Resultados (ver ADR-0031; nunca se confunden entre sí):

- ``OK`` (salida 0): cadena recomputada bien, sin huecos, todas las
  firmas de lote verifican con la clave pública de confianza y los
  anclajes que existen se comprobaron bien.
- ``PARTIAL`` (salida 0): cadena y firmas bien, pero el anclaje está
  apagado (sin anclaje externo que comprobar). Garantía solo local:
  protege contra terceros, NO contra el operador.
- ``FAIL`` (salida 1): manipulación detectada (hash que no recomputa,
  hueco en la secuencia, firma de lote inválida o ``prev_hash`` que no
  coincide).
- ``INCOMPLETE`` (salida 2): no se pudo comprobar algo (hay firmas de
  lote pero no se dio clave pública de confianza; hay registros de
  anclaje que no se pueden comprobar; archivo ilegible o ausente; lote
  completo sin firmar).

Regla de honestidad: un check parcial nunca se presenta como
verificación total. Por eso ``OK`` exige anclajes comprobados: si el
anclaje está apagado o no hay anclajes que comprobar, el mejor
resultado posible es ``PARTIAL``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

# Las funciones canónicas viven en el ledger y en keys: el verificador
# las importa en vez de duplicarlas, para que la serialización, el
# key_id y la carga de claves no puedan divergir entre escritor y
# verificador.
from gateway.audit.keys import key_id as key_id_of
from gateway.audit.keys import load_public_key_from_file as load_public_key
from gateway.audit.ledger import canonical_json
from gateway.audit.rekor import anchor_record_path, rekor_enabled, verify_anchor

GENESIS_PREV_HASH = "GENESIS"
# Tamaño de lote por defecto: 10, igual que el ledger (gateway/audit/ledger.py).
# Se puede cambiar con AGENTGUARD_AUDIT_BATCH_SIZE; el verificador debe
# usar el mismo tamaño con el que se firmaron los lotes.
DEFAULT_BATCH_SIZE = 10

OUTCOME_OK = "OK"
OUTCOME_PARTIAL = "PARTIAL"
OUTCOME_FAIL = "FAIL"
OUTCOME_INCOMPLETE = "INCOMPLETE"

# Mensaje obligatorio en todo resultado PARTIAL: la garantía local no
# protege contra el operador (ADR-0005, cláusula de honestidad).
PARTIAL_GUARANTEE_MSG = (
    "Garantía solo local: protege contra terceros, NO contra el operador. "
    "Sin anclaje externo, quien controla el servidor y las claves puede "
    "reescribir toda la cadena y firmarla de nuevo."
)

_ENTRY_FIELDS = (
    "seq", "timestamp", "tenant", "agent_id", "action", "decision",
    "reason", "trace_id", "prev_hash", "hash",
)
_SIGNATURE_FIELDS = (
    "type", "tenant", "seq", "batch_hash", "signature", "key_id",
    "timestamp",
)


@dataclass
class VerificationResult:
    """Resultado de verificar un ledger: nunca ambiguo."""

    outcome: str
    exit_code: int
    checks: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def canonical_hash(entry: dict) -> str:
    """SHA-256 canónico de una entrada sin el campo ``hash``.

    La serialización canónica es la del ledger
    (:func:`gateway.audit.ledger.canonical_json`); aquí solo se quita
    el campo ``hash`` y se aplica SHA-256, para no duplicar el formato.
    """
    payload = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def _batch_size() -> int:
    """Tamaño de lote: ``AGENTGUARD_AUDIT_BATCH_SIZE`` o 10 por defecto.

    El 10 es el mismo valor por defecto del ledger; si el operador
    cambió el tamaño al firmar, debe cambiarlo también aquí, o los
    lotes completos sin firmar se detectarán mal.
    """
    try:
        size = int(os.environ.get("AGENTGUARD_AUDIT_BATCH_SIZE", ""))
        return size if size > 0 else DEFAULT_BATCH_SIZE
    except ValueError:
        return DEFAULT_BATCH_SIZE


def _incomplete(message: str, checks: list[str]) -> VerificationResult:
    return VerificationResult(
        outcome=OUTCOME_INCOMPLETE, exit_code=2, checks=checks,
        errors=[message],
    )


def _fail(message: str, checks: list[str]) -> VerificationResult:
    return VerificationResult(
        outcome=OUTCOME_FAIL, exit_code=1, checks=checks, errors=[message],
    )


def verify_ledger(
    tenant: str,
    audit_dir: str | Path,
    public_key_path: str | Path | None = None,
    check_anchors: bool = True,
    batch_size: int | None = None,
) -> VerificationResult:
    """Verifica el ledger de ``tenant`` y devuelve el resultado.

    ``audit_dir`` es el directorio con ``<tenant>.jsonl`` (y, si los
    hay, ``<tenant>.anchors.jsonl`` y las claves en
    ``AGENTGUARD_AUDIT_KEYS_DIR``). ``public_key_path`` es la clave
    pública de confianza; si no se da, se busca en
    ``AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pub``. Con
    ``check_anchors=False`` no se comprueban los anclajes y el mejor
    resultado posible pasa a ser ``PARTIAL``.
    """
    audit_dir = Path(audit_dir)
    checks: list[str] = []
    ledger_path = audit_dir / f"{tenant}.jsonl"
    if not ledger_path.is_file():
        return _incomplete(
            f"no existe el ledger del tenant {tenant!r}: {ledger_path}",
            checks,
        )
    try:
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        return _incomplete(
            f"no se pudo leer el ledger {ledger_path}: {exc}", checks,
        )

    entries: list[dict] = []
    signatures: list[dict] = []
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return _incomplete(
                f"línea {lineno} del ledger no es JSON válido ({exc}); "
                "el archivo está ilegible y no se puede verificar",
                checks,
            )
        if not isinstance(record, dict):
            return _incomplete(
                f"línea {lineno} del ledger no es un objeto JSON; "
                "el archivo está ilegible y no se puede verificar",
                checks,
            )
        if record.get("type") == "batch_signature":
            signatures.append(record)
        else:
            entries.append(record)

    if not entries:
        return _incomplete(
            f"el ledger {ledger_path} no tiene entradas; no hay nada "
            "que verificar",
            checks,
        )

    # 1. Cadena: secuencia sin huecos, prev_hash encadenado y hash
    #    canónico recomputado, desde el génesis.
    hashes_by_seq: dict[int, str] = {}
    for index, entry in enumerate(entries):
        missing = [f for f in _ENTRY_FIELDS if f not in entry]
        if missing:
            return _incomplete(
                f"entrada en la línea {index + 1} incompleta: faltan "
                f"los campos {', '.join(missing)}; no se puede verificar",
                checks,
            )
        expected_seq = index + 1
        if entry["seq"] != expected_seq:
            return _fail(
                f"hueco en la secuencia: se esperaba seq {expected_seq} "
                f"y llegó seq {entry['seq']} (posición {index + 1} del "
                "archivo)",
                checks,
            )
        if entry.get("tenant") != tenant:
            return _fail(
                f"la entrada seq {entry['seq']} pertenece al tenant "
                f"{entry.get('tenant')!r}, no a {tenant!r}",
                checks,
            )
        expected_prev = (
            GENESIS_PREV_HASH if entry["seq"] == 1
            else hashes_by_seq[entry["seq"] - 1]
        )
        if entry["prev_hash"] != expected_prev:
            return _fail(
                f"la entrada seq {entry['seq']} tiene prev_hash "
                f"{str(entry['prev_hash'])[:16]}... pero el hash de la "
                f"entrada anterior es {expected_prev[:16]}...",
                checks,
            )
        recomputed = canonical_hash(entry)
        if recomputed != entry["hash"]:
            return _fail(
                f"la entrada seq {entry['seq']} no recomputa: su hash "
                f"guardado es {str(entry['hash'])[:16]}... y el "
                f"recalculado es {recomputed[:16]}... (el contenido "
                "fue modificado después de firmarse)",
                checks,
            )
        hashes_by_seq[entry["seq"]] = entry["hash"]
    last_seq = entries[-1]["seq"]
    checks.append(
        f"cadena: {len(entries)} entradas verificadas desde el génesis "
        f"(seq 1..{last_seq}), sin huecos y con hashes recalculados"
    )

    # 2. Firmas de lote: cada línea de firma debe cubrir el hash real
    #    de su seq, pertenecer a la clave de confianza y verificar.
    size = batch_size if batch_size else _batch_size()
    public_key: Ed25519PublicKey | None = None
    if signatures:
        public_key = _resolve_public_key(tenant, public_key_path, checks)
        if public_key is None:
            return _incomplete(
                "el ledger tiene firmas de lote pero no se dio ninguna "
                "clave pública de confianza (--public-key o "
                "AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pub); sin ella las "
                "firmas no se pueden comprobar",
                checks,
            )
    signed_seqs: set[int] = set()
    for sig in signatures:
        missing = [f for f in _SIGNATURE_FIELDS if f not in sig]
        if missing:
            return _incomplete(
                "línea de firma de lote incompleta: faltan los campos "
                f"{', '.join(missing)}; no se puede verificar",
                checks,
            )
        seq = sig["seq"]
        if seq not in hashes_by_seq:
            return _fail(
                f"la firma de lote apunta a seq {seq}, que no existe en "
                "el ledger",
                checks,
            )
        if sig["batch_hash"] != hashes_by_seq[seq]:
            return _fail(
                f"la firma de lote de seq {seq} cubre el hash "
                f"{str(sig['batch_hash'])[:16]}..., distinto del hash "
                f"real de esa entrada "
                f"({hashes_by_seq[seq][:16]}...)",
                checks,
            )
        if sig.get("tenant") != tenant:
            return _fail(
                f"la firma de lote de seq {seq} pertenece al tenant "
                f"{sig.get('tenant')!r}, no a {tenant!r}",
                checks,
            )
        if sig["key_id"] != key_id_of(public_key):
            return _fail(
                f"la firma de lote de seq {seq} dice ser de la clave "
                f"{str(sig['key_id'])[:16]}..., distinta de la clave "
                "pública de confianza",
                checks,
            )
        try:
            signature_bytes = base64.b64decode(sig["signature"])
            public_key.verify(
                signature_bytes, bytes.fromhex(sig["batch_hash"])
            )
        except (ValueError, InvalidSignature):
            return _fail(
                f"firma de lote inválida en seq {seq}: la firma no "
                "verifica con la clave pública de confianza",
                checks,
            )
        signed_seqs.add(seq)
    if signatures:
        checks.append(
            f"firmas: {len(signatures)} lote(s) verificados con la "
            "clave pública de confianza"
        )

    # 3. Lotes completos sin firmar: un lote ya cerrado (seq múltiplo
    #    del tamaño de lote) sin su línea de firma no se puede dar por
    #    verificado.
    closed_batches = last_seq // size
    unsigned = [
        batch * size
        for batch in range(1, closed_batches + 1)
        if batch * size not in signed_seqs
    ]
    if unsigned:
        return _incomplete(
            "lote(s) completo(s) sin firmar: "
            + ", ".join(f"seq {seq}" for seq in unsigned)
            + "; el lote cerró sin su línea de firma y no se puede "
            "verificar",
            checks,
        )

    # 4. Anclajes.
    anchors_ok = False
    anchors_checked = 0
    if check_anchors:
        result, anchors_ok, anchors_checked = _check_anchors(
            tenant, audit_dir, hashes_by_seq, checks,
        )
        if result is not None:
            return result
    else:
        checks.append("anclajes: no comprobados por petición (--no-anchors)")

    if anchors_ok:
        checks.append(
            f"anclajes: {anchors_checked} registro(s) comprobado(s) "
            "contra Rekor"
        )
        return VerificationResult(
            outcome=OUTCOME_OK, exit_code=0, checks=checks, errors=[],
        )
    checks.append(PARTIAL_GUARANTEE_MSG)
    return VerificationResult(
        outcome=OUTCOME_PARTIAL, exit_code=0, checks=checks, errors=[],
    )


def _resolve_public_key(
    tenant: str,
    public_key_path: str | Path | None,
    checks: list[str],
) -> Ed25519PublicKey | None:
    """Resuelve la clave pública de confianza o devuelve None.

    Prioridad: ``--public-key`` explícito, luego
    ``AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pub``. Si la ruta existe pero
    no se puede leer, se marca en ``checks`` y se devuelve None (el
    llamador lo traduce en INCOMPLETE).
    """
    candidates: list[Path] = []
    if public_key_path is not None:
        candidates.append(Path(public_key_path))
    keys_dir = os.environ.get("AGENTGUARD_AUDIT_KEYS_DIR")
    if keys_dir:
        candidates.append(Path(keys_dir) / f"{tenant}.pub")
    else:
        # Mismo valor por defecto que gateway/audit/keys.py.
        candidates.append(
            Path(__file__).resolve().parents[2] / "audit-keys" / f"{tenant}.pub"
        )
    for candidate in candidates:
        if candidate.is_file():
            try:
                return load_public_key(candidate)
            except (OSError, ValueError) as exc:
                checks.append(
                    f"clave pública: no se pudo cargar {candidate}: {exc}"
                )
                return None
    return None


def _check_anchors(
    tenant: str,
    audit_dir: Path,
    hashes_by_seq: dict[int, str],
    checks: list[str],
) -> tuple[VerificationResult | None, bool, int]:
    """Comprueba los registros de anclaje.

    Devuelve ``(resultado, anclajes_ok, nº_comprobados)``: ``resultado``
    es un VerificationResult (FAIL o INCOMPLETE) cuando algo impide
    dar el anclaje por bueno, o None cuando se puede seguir;
    ``anclajes_ok`` es True solo si hay registros y todos se
    comprobaron bien contra Rekor.
    """
    anchors_path = anchor_record_path(audit_dir, tenant)
    records: list[dict] = []
    if anchors_path.is_file():
        try:
            raw_lines = anchors_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            return (
                _incomplete(
                    f"no se pudo leer el archivo de anclajes "
                    f"{anchors_path}: {exc}",
                    checks,
                ),
                False,
                0,
            )
        for lineno, line in enumerate(raw_lines, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                return (
                    _incomplete(
                        f"línea {lineno} del archivo de anclajes no es "
                        f"JSON válido ({exc}); no se puede verificar",
                        checks,
                    ),
                    False,
                    0,
                )
            if not isinstance(record, dict):
                return (
                    _incomplete(
                        f"línea {lineno} del archivo de anclajes no es "
                        "un objeto JSON; no se puede verificar",
                        checks,
                    ),
                    False,
                    0,
                )
            records.append(record)

    if not records:
        if rekor_enabled():
            checks.append(
                "anclajes: activados (AGENTGUARD_AUDIT_REKOR=1) pero no "
                "hay ningún registro de anclaje que comprobar"
            )
            return (
                _incomplete(
                    "el anclaje Rekor está activado pero no hay registros "
                    "de anclaje; no se puede comprobar que los lotes se "
                    "hayan publicado",
                    checks,
                ),
                False,
                0,
            )
        checks.append("anclajes: apagados (AGENTGUARD_AUDIT_REKOR != 1)")
        return None, False, 0

    for record in records:
        batch_seq = record.get("batch_seq")
        batch_hash = record.get("batch_hash")
        status = record.get("status")
        if batch_seq not in hashes_by_seq:
            return (
                _fail(
                    f"el registro de anclaje apunta al lote seq "
                    f"{batch_seq}, que no existe en el ledger",
                    checks,
                ),
                False,
                0,
            )
        if batch_hash != hashes_by_seq[batch_seq]:
            return (
                _fail(
                    f"el registro de anclaje del lote seq {batch_seq} "
                    f"cubre el hash {str(batch_hash)[:16]}..., distinto "
                    f"del hash real de esa entrada "
                    f"({hashes_by_seq[batch_seq][:16]}...)",
                    checks,
                ),
                False,
                0,
            )
        if status in ("pending", "unverified"):
            return (
                _incomplete(
                    f"el anclaje del lote seq {batch_seq} está en estado "
                    f"{status!r}: no se ha comprobado contra Rekor",
                    checks,
                ),
                False,
                0,
            )
        verdict = verify_anchor(record)
        if verdict is False:
            return (
                _fail(
                    f"Rekor contradice el anclaje del lote seq "
                    f"{batch_seq}: la entrada existe pero su hash no "
                    "coincide con el del lote",
                    checks,
                ),
                False,
                0,
            )
        if verdict is None:
            return (
                _incomplete(
                    f"el anclaje del lote seq {batch_seq} no se puede "
                    "comprobar contra Rekor (sin acceso al log o sin "
                    "clave del log); no se puede verificar",
                    checks,
                ),
                False,
                0,
            )
    return None, True, len(records)


