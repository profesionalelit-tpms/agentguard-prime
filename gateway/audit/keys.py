"""Claves Ed25519 por tenant para la firma de lotes de auditoría.

Una clave por tenant. Si existe ``AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pem``
(PEM PKCS8) se usa esa clave; si no, se genera una clave efímera en
memoria y se avisa en el log (modo laboratorio: la clave muere con el
proceso y las firmas no se podrán verificar tras reiniciar).

Aquí nunca se escribe ninguna clave: ni en el repo ni en el directorio
de auditoría. La clave pública correspondiente vive en
``<tenant>.pub`` junto a la privada, puesta ahí por el operador.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

logger = logging.getLogger(__name__)

# Raíz del repo: el archivo vive en gateway/audit/, así que la raíz
# es el tercer padre (gateway/audit -> gateway -> raíz). Antes era
# parent.parent y resolvía a gateway/, con lo que el dir por defecto
# caía en gateway/audit-keys en vez de <raíz del repo>/audit-keys.
_REPO_ROOT = Path(__file__).resolve().parents[2]

# Nombre por defecto del directorio de claves (solo lectura).
DEFAULT_KEYS_DIRNAME = "audit-keys"

# Caché de claves por tenant: la clave efímera de laboratorio debe ser la
# misma durante toda la vida del proceso, o cada lote se firmaría con una
# clave distinta y su key_id cambiaría.
_KEY_CACHE: dict[str, Ed25519PrivateKey] = {}
_CACHE_LOCK = threading.Lock()


def _keys_dir() -> Path:
    """Directorio de claves, configurable por entorno."""
    env = os.environ.get("AGENTGUARD_AUDIT_KEYS_DIR")
    if env:
        return Path(env)
    return _REPO_ROOT / DEFAULT_KEYS_DIRNAME


def _private_key_path(tenant: str) -> Path:
    """Ruta de la clave privada PEM de un tenant."""
    return _keys_dir() / f"{tenant}.pem"


def _load_private_key_from_file(path: Path) -> Ed25519PrivateKey:
    """Carga una clave privada Ed25519 en PEM PKCS8."""
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"La clave de {path} no es Ed25519 (PKCS8)")
    return key


def get_signing_key(tenant: str) -> Ed25519PrivateKey:
    """Devuelve la clave privada Ed25519 del tenant.

    Usa ``<keys_dir>/<tenant>.pem`` si existe; si no, genera una clave
    efímera en memoria (modo laboratorio) y registra un warning en el
    log. La clave queda en caché por tenant durante la vida del proceso.
    """
    with _CACHE_LOCK:
        cached = _KEY_CACHE.get(tenant)
        if cached is not None:
            return cached
        path = _private_key_path(tenant)
        if path.is_file():
            key = _load_private_key_from_file(path)
            logger.info("Clave de firma cargada de %s", path)
        else:
            key = Ed25519PrivateKey.generate()
            logger.warning(
                "No existe clave de firma para el tenant %s en %s; se genera "
                "una clave efímera en memoria (modo laboratorio): las firmas "
                "de este proceso no se podrán verificar tras reiniciar.",
                tenant,
                path,
            )
        _KEY_CACHE[tenant] = key
        return key


def get_public_key(tenant: str) -> Ed25519PublicKey:
    """Devuelve la clave pública Ed25519 del tenant."""
    return get_signing_key(tenant).public_key()


def key_id(public_key: Ed25519PublicKey) -> str:
    """Identificador de una clave: SHA-256 en hex de la pública en bytes crudos."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()


def load_public_key_from_file(path: str | Path) -> Ed25519PublicKey:
    """Carga una clave pública desde un archivo.

    Acepta PEM (SubjectPublicKeyInfo, el formato de ``<tenant>.pub``) o
    32 bytes crudos Ed25519.
    """
    data = Path(path).read_bytes()
    try:
        key = serialization.load_pem_public_key(data)
    except ValueError:
        # No es PEM: puede ser la pública en crudo (32 bytes).
        if len(data) == 32:
            return Ed25519PublicKey.from_public_bytes(data)
        raise ValueError(
            f"No se pudo cargar una clave pública Ed25519 de {path}"
        ) from None
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"La clave pública de {path} no es Ed25519")
    return key
