"""Tests del verificador de auditoría (gateway/audit/verify.py).

Los ledgers de prueba se construyen a mano con ``hashlib`` y
``cryptography`` siguiendo el contrato compartido, sin depender del
módulo del ledger: así esta suite no se acopla a la implementación
del escritor y detecta divergencias entre ambos lados.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from gateway.audit.cli import main as cli_main
from gateway.audit.rekor import (
    RekorError,
    RekorUnavailableError,
    anchor,
    verify_anchor,
)
from gateway.audit.verify import verify_ledger

TENANT = "tenant-prueba"
BATCH_SIZE = 5


def _canonical_hash(entry_sin_hash: dict) -> str:
    """Hash canónico del contrato, calculado aquí a mano."""
    encoded = json.dumps(
        entry_sin_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _key_id(public_key) -> str:
    raw = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return hashlib.sha256(raw).hexdigest()


def _build_ledger(
    audit_dir: Path,
    private_key,
    n_entries: int = 10,
    sign_batches: set[int] | None = None,
    signing_key=None,
    anchor_records: list[dict] | None = None,
) -> Path:
    """Escribe <tenant>.jsonl (y .anchors.jsonl si se piden anclajes).

    ``sign_batches``: seqs de cierre de lote que llevan su línea de
    firma (por defecto, todos los múltiplos de BATCH_SIZE).
    ``signing_key``: clave con la que se firman los lotes (por defecto
    la del tenant; otra clave simula una firma ajena).
    """
    if sign_batches is None:
        sign_batches = {
            seq for seq in range(1, n_entries + 1) if seq % BATCH_SIZE == 0
        }
    signing_key = signing_key if signing_key is not None else private_key
    prev_hash = "GENESIS"
    lines: list[str] = []
    hashes_by_seq: dict[int, str] = {}
    for seq in range(1, n_entries + 1):
        entry = {
            "seq": seq,
            "timestamp": "2026-12-02T10:00:00+00:00",
            "tenant": TENANT,
            "agent_id": "agente-demo",
            "action": "tools/call",
            "decision": "allowed",
            "reason": f"motivo {seq}",
            "trace_id": f"trace-{seq}",
            "prev_hash": prev_hash,
        }
        entry["hash"] = _canonical_hash(entry)
        hashes_by_seq[seq] = entry["hash"]
        prev_hash = entry["hash"]
        lines.append(json.dumps(entry, sort_keys=True))
        if seq in sign_batches:
            signature = base64.b64encode(
                signing_key.sign(bytes.fromhex(entry["hash"]))
            ).decode("ascii")
            lines.append(json.dumps({
                "type": "batch_signature",
                "tenant": TENANT,
                "seq": seq,
                "batch_hash": entry["hash"],
                "signature": signature,
                "key_id": _key_id(signing_key.public_key()),
                "timestamp": "2026-12-02T10:00:00+00:00",
            }, sort_keys=True))
    ledger_path = audit_dir / f"{TENANT}.jsonl"
    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if anchor_records is not None:
        anchors_path = audit_dir / f"{TENANT}.anchors.jsonl"
        anchors_path.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in anchor_records)
            + "\n",
            encoding="utf-8",
        )
    return ledger_path


@pytest.fixture
def claves(tmp_path):
    """Clave Ed25519 del tenant y su .pub en bytes crudos."""
    private_key = Ed25519PrivateKey.generate()
    public_path = tmp_path / f"{TENANT}.pub"
    public_path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )
    return private_key, public_path


@pytest.fixture(autouse=True)
def _entorno_limpio(monkeypatch):
    """Aísla las variables de entorno de auditoría en cada test."""
    monkeypatch.setenv("AGENTGUARD_AUDIT_REKOR", "0")
    monkeypatch.delenv("AGENTGUARD_AUDIT_KEYS_DIR", raising=False)
    monkeypatch.delenv("AGENTGUARD_AUDIT_BATCH_SIZE", raising=False)


def test_cadena_valida_con_clave_y_anclaje_ok(tmp_path, claves, monkeypatch):
    """Cadena válida + clave de confianza + anclaje comprobado -> OK."""
    private_key, public_path = claves
    _build_ledger(
        tmp_path, private_key,
        anchor_records=[{
            "batch_seq": 10, "batch_hash": None, "rekor_uuid": "uuid-demo",
            "timestamp": "2026-12-02T10:00:00+00:00", "status": "anchored",
        }],
    )
    # Rellena el batch_hash real del lote 10 en el registro de anclaje.
    lines = (tmp_path / f"{TENANT}.jsonl").read_text().splitlines()
    last_hash = json.loads(lines[-2])["hash"]
    anchors_path = tmp_path / f"{TENANT}.anchors.jsonl"
    record = json.loads(anchors_path.read_text())
    record["batch_hash"] = last_hash
    anchors_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    monkeypatch.setenv("AGENTGUARD_AUDIT_REKOR", "1")
    monkeypatch.setattr(
        "gateway.audit.verify.verify_anchor", lambda record: True
    )
    result = verify_ledger(
        TENANT, tmp_path, public_key_path=public_path, batch_size=BATCH_SIZE
    )
    assert result.outcome == "OK"
    assert result.exit_code == 0
    assert result.errors == []
    assert any("10 entradas" in c for c in result.checks)
    assert any("2 lote(s)" in c for c in result.checks)


def test_misma_cadena_sin_clave_publica_incomplete(tmp_path, claves):
    """Firmas de lote sin clave pública de confianza -> INCOMPLETE."""
    private_key, _public_path = claves
    _build_ledger(tmp_path, private_key)
    result = verify_ledger(TENANT, tmp_path, batch_size=BATCH_SIZE)
    assert result.outcome == "INCOMPLETE"
    assert result.exit_code == 2
    assert any("clave pública" in e for e in result.errors)


def test_cadena_con_anclaje_apagado_partial(tmp_path, claves):
    """Cadena + firmas bien, anclaje apagado -> PARTIAL con garantía local."""
    private_key, public_path = claves
    _build_ledger(tmp_path, private_key)
    result = verify_ledger(
        TENANT, tmp_path, public_key_path=public_path, batch_size=BATCH_SIZE
    )
    assert result.outcome == "PARTIAL"
    assert result.exit_code == 0
    assert any("Garantía solo local" in c for c in result.checks)
    assert any("NO contra el operador" in c for c in result.checks)


def test_cambiar_reason_pasado_fail(tmp_path, claves):
    """Modificar un `reason` ya registrado -> FAIL (el hash no recomputa)."""
    private_key, public_path = claves
    ledger_path = _build_ledger(tmp_path, private_key)
    lines = ledger_path.read_text().splitlines()
    entry = json.loads(lines[2])
    entry["reason"] = "motivo manipulado"
    lines[2] = json.dumps(entry, sort_keys=True)
    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = verify_ledger(
        TENANT, tmp_path, public_key_path=public_path, batch_size=BATCH_SIZE
    )
    assert result.outcome == "FAIL"
    assert result.exit_code == 1
    assert any("seq 3" in e for e in result.errors)


def test_borrar_entrada_fail_hueco(tmp_path, claves):
    """Borrar una entrada -> FAIL (hueco en la secuencia)."""
    private_key, public_path = claves
    ledger_path = _build_ledger(tmp_path, private_key)
    lines = ledger_path.read_text().splitlines()
    # Borra la entrada seq 5 (las firmas de lote se quedan).
    lines = [
        line for line in lines
        if not (json.loads(line).get("seq") == 5
                and json.loads(line).get("type") != "batch_signature")
    ]
    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = verify_ledger(
        TENANT, tmp_path, public_key_path=public_path, batch_size=BATCH_SIZE
    )
    assert result.outcome == "FAIL"
    assert result.exit_code == 1
    assert any("hueco" in e for e in result.errors)


def test_firma_de_lote_con_otra_clave_fail(tmp_path, claves):
    """Firma de lote con otra clave Ed25519 -> FAIL."""
    private_key, public_path = claves
    otra_clave = Ed25519PrivateKey.generate()
    _build_ledger(tmp_path, private_key, signing_key=otra_clave)
    result = verify_ledger(
        TENANT, tmp_path, public_key_path=public_path, batch_size=BATCH_SIZE
    )
    assert result.outcome == "FAIL"
    assert result.exit_code == 1
    assert any("clave" in e for e in result.errors)


def test_anclaje_unverified_sin_rekor_incomplete(tmp_path, claves):
    """Anclaje `unverified` sin acceso a Rekor -> INCOMPLETE."""
    private_key, public_path = claves
    _build_ledger(tmp_path, private_key)
    last_hash = json.loads(
        (tmp_path / f"{TENANT}.jsonl").read_text().splitlines()[-2]
    )["hash"]
    (tmp_path / f"{TENANT}.anchors.jsonl").write_text(
        json.dumps({
            "batch_seq": 10, "batch_hash": last_hash,
            "rekor_uuid": None,
            "timestamp": "2026-12-02T10:00:00+00:00",
            "status": "unverified",
        }) + "\n",
        encoding="utf-8",
    )
    result = verify_ledger(
        TENANT, tmp_path, public_key_path=public_path, batch_size=BATCH_SIZE
    )
    assert result.outcome == "INCOMPLETE"
    assert result.exit_code == 2
    assert any("unverified" in e for e in result.errors)


def test_archivo_ausente_incomplete(tmp_path):
    """Ledger ausente -> INCOMPLETE, nunca OK ni FAIL."""
    result = verify_ledger(TENANT, tmp_path, batch_size=BATCH_SIZE)
    assert result.outcome == "INCOMPLETE"
    assert result.exit_code == 2
    assert any("no existe" in e for e in result.errors)


def test_lote_completo_sin_firmar_incomplete(tmp_path, claves):
    """Lote cerrado (seq 10) sin su línea de firma -> INCOMPLETE."""
    private_key, public_path = claves
    _build_ledger(tmp_path, private_key, sign_batches={5})
    result = verify_ledger(
        TENANT, tmp_path, public_key_path=public_path, batch_size=BATCH_SIZE
    )
    assert result.outcome == "INCOMPLETE"
    assert result.exit_code == 2
    assert any("seq 10" in e for e in result.errors)


def test_cli_verify_partial(tmp_path, claves, capsys):
    """El CLI imprime el resumen y sale con el código del resultado."""
    private_key, public_path = claves
    _build_ledger(tmp_path, private_key)
    code = cli_main([
        "verify", TENANT,
        "--audit-dir", str(tmp_path),
        "--public-key", str(public_path),
    ])
    assert code == 0
    out = capsys.readouterr().out
    assert "PARTIAL" in out
    assert "Garantía solo local" in out
    assert "10 entradas" in out


def test_cli_verify_help():
    """`python -m gateway.audit verify --help` funciona (código 0)."""
    proc = subprocess.run(
        [sys.executable, "-m", "gateway.audit", "verify", "--help"],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0
    assert "tenant" in proc.stdout


def test_rekor_apagado_no_hace_nada(monkeypatch):
    """Con AGENTGUARD_AUDIT_REKOR != 1, anchor() devuelve None."""
    monkeypatch.setenv("AGENTGUARD_AUDIT_REKOR", "0")
    assert anchor("a" * 64) is None


def test_rekor_activado_sin_cli_falla_claro(monkeypatch):
    """Anclaje activado sin rekor-cli: error claro, nunca éxito fingido."""
    monkeypatch.setenv("AGENTGUARD_AUDIT_REKOR", "1")
    monkeypatch.setattr("gateway.audit.rekor.rekor_cli_path", lambda: None)
    with pytest.raises(RekorUnavailableError, match="rekor-cli"):
        anchor("a" * 64)


# --- Anclaje Rekor con CLI simulado (sin red ni rekor-cli real) -----------
# El CLI se simula con monkeypatch de subprocess.run: lo que se prueba
# es el comportamiento de anchor()/verify_anchor() ante cada salida
# posible del CLI, no el CLI en sí.

_UUID = "123e4567-e89b-12d3-a456-426614174000"
_HASH = "b" * 64


def _fake_run_factory(monkeypatch, stdout="", returncode=0, exc=None):
    """Simula subprocess.run en gateway.audit.rekor y registra el comando."""
    calls = []

    def _fake_run(cmd, **kwargs):
        calls.append(cmd)
        if exc is not None:
            raise exc
        return subprocess.CompletedProcess(cmd, returncode, stdout, "")

    monkeypatch.setattr("gateway.audit.rekor.subprocess.run", _fake_run)
    return calls


def _rekor_json_con_hash(batch_hash):
    """Salida de `rekor-cli get --format json` con el hash dado."""
    body = base64.b64encode(json.dumps({
        "spec": {"data": {"hash": {"value": batch_hash}}},
    }).encode()).decode()
    return json.dumps({"body": body})


def _rekor_on(monkeypatch):
    """Anclaje activado con un rekor-cli ficticio en PATH."""
    monkeypatch.setenv("AGENTGUARD_AUDIT_REKOR", "1")
    monkeypatch.setattr(
        "gateway.audit.rekor.rekor_cli_path", lambda: "rekor-cli"
    )


def test_anchor_devuelve_uuid_de_la_salida_plana(monkeypatch):
    """`rekor-cli upload` imprime el UUID en una línea: anchor lo devuelve."""
    _rekor_on(monkeypatch)
    calls = _fake_run_factory(monkeypatch, stdout=f"Created entry\n{_UUID}\n")
    assert anchor(_HASH) == _UUID
    assert calls[0] == ["rekor-cli", "upload", "--artifact-hash", _HASH]


def test_anchor_acepta_uuid_en_json(monkeypatch):
    """Salida JSON con campo uuid: anchor extrae el UUID igual."""
    _rekor_on(monkeypatch)
    _fake_run_factory(monkeypatch, stdout=json.dumps({"uuid": _UUID}))
    assert anchor(_HASH) == _UUID


def test_anchor_sin_uuid_falla_claro(monkeypatch):
    """El CLI responde 0 pero sin UUID: error, nunca éxito fingido."""
    _rekor_on(monkeypatch)
    _fake_run_factory(monkeypatch, stdout="todo bien, sin uuid\n")
    with pytest.raises(RekorError, match="UUID"):
        anchor(_HASH)


def test_anchor_cli_con_error_falla_claro(monkeypatch):
    """`rekor-cli upload` con código distinto de 0: RekorError con el stderr."""
    _rekor_on(monkeypatch)

    def _falla(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "", "fallo de red")

    monkeypatch.setattr("gateway.audit.rekor.subprocess.run", _falla)
    with pytest.raises(RekorError, match="código 1"):
        anchor(_HASH)


def test_anchor_sin_red_falla_claro(monkeypatch):
    """El CLI no arranca (OSError) o expira: RekorUnavailableError."""
    _rekor_on(monkeypatch)
    _fake_run_factory(monkeypatch, exc=OSError("sin red"))
    with pytest.raises(RekorUnavailableError, match="contactar"):
        anchor(_HASH)
    _fake_run_factory(
        monkeypatch, exc=subprocess.TimeoutExpired("rekor-cli", 60)
    )
    with pytest.raises(RekorUnavailableError, match="contactar"):
        anchor(_HASH)


def test_verify_anchor_confirma_hash_coincidente(monkeypatch):
    """Rekor devuelve la entrada con el mismo hash: True."""
    _rekor_on(monkeypatch)
    _fake_run_factory(monkeypatch, stdout=_rekor_json_con_hash(_HASH))
    record = {
        "batch_seq": 10, "batch_hash": _HASH,
        "rekor_uuid": _UUID, "status": "anchored",
    }
    assert verify_anchor(record) is True


def test_verify_anchor_contradice_hash_distinto(monkeypatch):
    """Rekor responde pero el hash no coincide: False (manipulación)."""
    _rekor_on(monkeypatch)
    _fake_run_factory(monkeypatch, stdout=_rekor_json_con_hash("c" * 64))
    record = {
        "batch_seq": 10, "batch_hash": _HASH,
        "rekor_uuid": _UUID, "status": "anchored",
    }
    assert verify_anchor(record) is False


def test_verify_anchor_sin_poder_comprobar_devuelve_none(monkeypatch):
    """Sin UUID, con estado pending, con anclaje apagado o sin CLI: None."""
    record = {
        "batch_seq": 10, "batch_hash": _HASH,
        "rekor_uuid": _UUID, "status": "anchored",
    }
    # Estado pending: no se intenta comprobar.
    assert verify_anchor({**record, "status": "pending"}) is None
    # Sin UUID: no hay entrada que pedir.
    assert verify_anchor({**record, "rekor_uuid": None}) is None
    # Anclaje apagado: no se habla con Rekor.
    monkeypatch.setenv("AGENTGUARD_AUDIT_REKOR", "0")
    assert verify_anchor(record) is None
    # CLI que falla: no comprobable, no False.
    _rekor_on(monkeypatch)
    _fake_run_factory(monkeypatch, returncode=1)
    assert verify_anchor(record) is None


def test_verify_ledger_ok_con_anclaje_comprobado(tmp_path, claves, monkeypatch):
    """Cadena + firmas + anclaje comprobado contra Rekor: OK (código 0)."""
    private_key, public_path = claves
    _build_ledger(tmp_path, private_key)
    last_hash = json.loads(
        (tmp_path / f"{TENANT}.jsonl").read_text().splitlines()[-2]
    )["hash"]
    (tmp_path / f"{TENANT}.anchors.jsonl").write_text(
        json.dumps({
            "batch_seq": 10, "batch_hash": last_hash,
            "rekor_uuid": _UUID,
            "timestamp": "2026-12-02T10:00:00+00:00",
            "status": "anchored",
        }) + "\n",
        encoding="utf-8",
    )
    _rekor_on(monkeypatch)
    _fake_run_factory(
        monkeypatch, stdout=_rekor_json_con_hash(last_hash)
    )
    result = verify_ledger(
        TENANT, tmp_path, public_key_path=public_path, batch_size=BATCH_SIZE
    )
    assert result.outcome == "OK"
    assert result.exit_code == 0
    assert any("anclajes" in c for c in result.checks)
