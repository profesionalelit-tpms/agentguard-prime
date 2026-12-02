"""Tests del ledger de auditoría con hash encadenado (Fase 5).

Todos los tests escriben solo en ``tmp_path``: nunca tocan el
directorio de auditoría del repo ni el del entorno.
"""

import base64
import hashlib
import json
import logging

import pytest

from gateway.audit import canonical_json, get_ledger
from gateway.audit.keys import get_public_key, key_id
from gateway.audit.ledger import AuditLedger


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    """Ledger apuntando a un directorio temporal, sin tamaño de lote en env."""
    monkeypatch.setenv("AGENTGUARD_AUDIT_DIR", str(tmp_path))
    monkeypatch.delenv("AGENTGUARD_AUDIT_BATCH_SIZE", raising=False)
    monkeypatch.delenv("AGENTGUARD_AUDIT_KEYS_DIR", raising=False)
    return AuditLedger(audit_dir=tmp_path)


def _read_lines(tmp_path, tenant):
    """Líneas JSON del archivo del tenant, ya parseadas."""
    text = (tmp_path / f"{tenant}.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _hash_of(entry_sin_hash):
    return hashlib.sha256(canonical_json(entry_sin_hash)).hexdigest()


def test_append_y_relectura(ledger):
    entry = ledger.append(
        "tenant-a", "agent-1", "tools/call", "allowed_observed",
        reason="llamada permitida", trace_id="trace-1",
    )
    assert entry is not None
    assert entry["seq"] == 1
    assert entry["prev_hash"] == "GENESIS"
    assert entry["tenant"] == "tenant-a"
    assert entry["agent_id"] == "agent-1"
    assert entry["action"] == "tools/call"
    assert entry["decision"] == "allowed_observed"
    assert entry["reason"] == "llamada permitida"
    assert entry["trace_id"] == "trace-1"
    assert entry["timestamp"]
    # El hash guardado es el SHA-256 del JSON canónico sin el campo hash.
    sin_hash = {k: v for k, v in entry.items() if k != "hash"}
    assert entry["hash"] == _hash_of(sin_hash)

    assert ledger.last_seq("tenant-a") == 1
    assert ledger.read_entries("tenant-a") == [entry]
    assert ledger.verify_chain("tenant-a") == []


def test_cadena_encadenada(ledger):
    entries = [
        ledger.append("tenant-a", "agent-1", "tools/call", "allowed_observed")
        for _ in range(5)
    ]
    assert [e["seq"] for e in entries] == [1, 2, 3, 4, 5]
    assert entries[0]["prev_hash"] == "GENESIS"
    for anterior, actual in zip(entries, entries[1:]):
        assert actual["prev_hash"] == anterior["hash"]
    assert ledger.last_seq("tenant-a") == 5
    assert ledger.verify_chain("tenant-a") == []


def test_canonical_json_es_determinista_y_utf8():
    a = {"b": 1, "a": "acción"}
    b = {"a": "acción", "b": 1}
    assert canonical_json(a) == canonical_json(b)
    assert canonical_json(a) == b'{"a":"acci\xc3\xb3n","b":1}'


def test_firma_de_lote_cada_n_entradas(ledger, tmp_path):
    ledger.batch_size = 3
    tenant = "tenant-lotes"
    for _ in range(6):
        ledger.append(tenant, "agent-1", "tools/call", "allowed_observed")

    lines = _read_lines(tmp_path, tenant)
    assert len(lines) == 8  # 6 entradas + 2 firmas de lote
    entries = [ln for ln in lines if ln.get("type") != "batch_signature"]
    firmas = [ln for ln in lines if ln.get("type") == "batch_signature"]
    assert len(entries) == 6
    assert len(firmas) == 2
    # Las firmas van justo después de la entrada 3 y de la 6.
    assert lines[3] is firmas[0] and lines[7] is firmas[1]

    public_key = get_public_key(tenant)
    for firma, seq_esperado in zip(firmas, [3, 6]):
        assert firma["tenant"] == tenant
        assert firma["seq"] == seq_esperado
        assert firma["batch_hash"] == entries[seq_esperado - 1]["hash"]
        assert firma["key_id"] == key_id(public_key)
        assert firma["timestamp"]
        # La firma verifica contra la pública del tenant.
        public_key.verify(
            base64.b64decode(firma["signature"]),
            bytes.fromhex(firma["batch_hash"]),
        )
    # Las firmas no forman parte de la cadena.
    assert ledger.verify_chain(tenant) == []
    assert [e["seq"] for e in ledger.read_entries(tenant)] == [1, 2, 3, 4, 5, 6]


def test_manipular_reason_rompe_la_cadena(ledger, tmp_path):
    tenant = "tenant-manipulado"
    for _ in range(3):
        ledger.append(tenant, "agent-1", "tools/call", "allowed_observed",
                      reason="original")
    assert ledger.verify_chain(tenant) == []

    path = tmp_path / f"{tenant}.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    segunda = json.loads(lines[1])
    segunda["reason"] = "manipulado"
    lines[1] = json.dumps(segunda, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    errores = ledger.verify_chain(tenant)
    assert errores
    assert any("hash" in e for e in errores)


def test_borrar_entrada_del_medio_rompe_la_secuencia(ledger, tmp_path):
    tenant = "tenant-hueco"
    for _ in range(4):
        ledger.append(tenant, "agent-1", "tools/call", "allowed_observed")
    assert ledger.verify_chain(tenant) == []

    path = tmp_path / f"{tenant}.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[1]  # borra la entrada seq 2
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    errores = ledger.verify_chain(tenant)
    assert len(errores) >= 2
    assert any("seq 3" in e for e in errores)
    assert any("prev_hash" in e for e in errores)


def test_append_con_dir_no_escribible_devuelve_none(tmp_path):
    # Un archivo donde debería ir el directorio: mkdir falla con OSError
    # (robusto aunque los tests corran como root, donde chmod no bloquea).
    bloqueado = tmp_path / "bloqueado"
    bloqueado.write_text("soy un archivo, no un directorio")
    ledger = AuditLedger(audit_dir=bloqueado)
    assert ledger.append("t1", "a1", "tools/call", "allowed_observed") is None


def test_clave_efimera_avisa_en_el_log(tmp_path, caplog):
    # batch_size=1 para que el primer append ya firme y cargue la clave.
    ledger = AuditLedger(audit_dir=tmp_path, batch_size=1)
    with caplog.at_level(logging.WARNING, logger="gateway.audit.keys"):
        ledger.append("tenant-efimero-xyz", "a1", "tools/call", "allowed")
    assert "efímera" in caplog.text


def test_tenant_sin_archivo_no_tiene_errores(ledger):
    assert ledger.verify_chain("tenant-inexistente") == []
    assert ledger.read_entries("tenant-inexistente") == []
    assert ledger.last_seq("tenant-inexistente") == 0


def test_archivo_corrupto_lanza_excepcion_clara(ledger, tmp_path):
    tenant = "tenant-corrupto"
    ledger.append(tenant, "a1", "tools/call", "allowed")
    path = tmp_path / f"{tenant}.jsonl"
    path.write_text(path.read_text(encoding="utf-8") + "esto no es json\n",
                    encoding="utf-8")
    with pytest.raises(ValueError, match="corrupto"):
        ledger.append(tenant, "a1", "tools/call", "allowed")
    with pytest.raises(ValueError, match="corrupto"):
        ledger.last_seq(tenant)


def test_batch_size_menor_que_uno_se_ajusta_a_uno(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_AUDIT_BATCH_SIZE", "0")
    assert AuditLedger().batch_size == 1
    monkeypatch.setenv("AGENTGUARD_AUDIT_BATCH_SIZE", "no-entero")
    assert AuditLedger().batch_size == 10


def test_get_ledger_respeta_el_env_en_cada_llamada(tmp_path, monkeypatch):
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    monkeypatch.setenv("AGENTGUARD_AUDIT_DIR", str(dir_a))
    primero = get_ledger()
    assert get_ledger() is primero
    assert primero.audit_dir == dir_a
    monkeypatch.setenv("AGENTGUARD_AUDIT_DIR", str(dir_b))
    segundo = get_ledger()
    assert segundo is not primero
    assert segundo.audit_dir == dir_b


def test_dir_por_defecto_es_raiz_del_repo_audit_data(monkeypatch):
    """Sin AGENTGUARD_AUDIT_DIR, el ledger apunta a <raíz>/audit-data.

    Regresión: _REPO_ROOT se calculaba como parent.parent del archivo
    (gateway/audit/ledger.py), lo que resolvía a gateway/ y el dir por
    defecto caía en gateway/audit-data. Solo se comprueba la ruta
    calculada: no se escribe nada en el repo.
    """
    from pathlib import Path

    import gateway.audit.keys as keys_module
    import gateway.audit.ledger as ledger_module

    monkeypatch.delenv("AGENTGUARD_AUDIT_DIR", raising=False)
    monkeypatch.delenv("AGENTGUARD_AUDIT_KEYS_DIR", raising=False)
    repo_root = Path(ledger_module.__file__).resolve().parents[2]
    assert repo_root.name == "agentguard-prime"
    assert (repo_root / "gateway" / "audit" / "ledger.py").is_file()
    assert AuditLedger().audit_dir == repo_root / "audit-data"
    assert ledger_module._default_audit_dir() == repo_root / "audit-data"
    # El mismo cálculo vivía en keys.py: el dir de claves por defecto
    # también era gateway/audit-keys en vez de <raíz>/audit-keys.
    assert keys_module._keys_dir() == repo_root / "audit-keys"


def test_dir_por_defecto_del_verificador_coincide_con_el_ledger(monkeypatch):
    """El CLI usa el mismo dir por defecto que el ledger (sin env).

    El verificador ya resolvía bien la raíz (parents[2]); este test
    fija que escritor y verificador sigan apuntando al mismo sitio.
    """
    from pathlib import Path

    import gateway.audit.cli as cli_module
    import gateway.audit.ledger as ledger_module

    monkeypatch.delenv("AGENTGUARD_AUDIT_DIR", raising=False)
    repo_root = Path(ledger_module.__file__).resolve().parents[2]
    args = cli_module.build_parser().parse_args(["verify", "acme"])
    assert cli_module._audit_dir_from(args) == repo_root / "audit-data"
    assert cli_module._audit_dir_from(args) == ledger_module._default_audit_dir()
