"""Capa 3: detección de secretos y PII (Fase 6).

Más de 50 patrones de secretos con formato conocido (claves de
nube, tokens, JWT, PEM, asignaciones ``password=``...) y de PII
(email, teléfono, SSN, tarjeta con validación de Luhn). Un formato
conocido es siempre bloqueante (``blocking=True``), con confianza
entre 0.85 y 0.95.

Además, detección por entropía de Shannon: un token de 20 o más
caracteres con entropía igual o superior a 4.5 bits por carácter
probablemente sea un secreto sin formato conocido. Es solo un aviso
(``SEC-HIGH-ENTROPY``, ``blocking=False``, confianza 0.6) y nunca se
emite para un token que ya coincidió con un patrón conocido.

Orden de los patrones: primero los de formato distintivo (claves,
tokens, URLs con credenciales) y después los genéricos
(asignaciones, email, teléfono). Así, p. ej., una URL de base de
datos se reporta como ``SEC-DB-URL`` y no como un email suelto
dentro de ella; los solapamientos se descartan.

``mask_secrets`` reemplaza cada coincidencia por
``[REDACTED:<TIPO>]`` y es idempotente. Se aplica siempre a
cualquier texto que acabe en un ``Finding.message`` o
``matched_text``: ningún secreto sale del paquete en claro.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from .types import Finding

# Umbral de entropía de Shannon (bits por carácter) para marcar un
# token como posible secreto sin formato conocido.
ENTROPY_THRESHOLD = 4.5
# Longitud mínima del token para la detección por entropía.
ENTROPY_MIN_LENGTH = 20

_TOKEN_RE = re.compile(r"[A-Za-z0-9_+/\-=]{20,}")


@dataclass(frozen=True)
class SecretPattern:
    """Un patrón de secreto: id, etiqueta de enmascarado y confianza."""

    pattern_id: str
    label: str  # tipo que aparece en [REDACTED:<TIPO>]
    regex: re.Pattern[str]
    confidence: float
    blocking: bool = True
    needs_luhn: bool = False


def _secret(
    pattern_id: str,
    label: str,
    expression: str,
    confidence: float,
    *,
    blocking: bool = True,
    needs_luhn: bool = False,
) -> SecretPattern:
    return SecretPattern(
        pattern_id, label, re.compile(expression), confidence, blocking, needs_luhn
    )


# ---------------------------------------------------------------------------
# Patrones con formato distintivo (van primero; ver docstring del módulo).
# ---------------------------------------------------------------------------
SECRET_PATTERNS: list[SecretPattern] = [
    _secret("SEC-AWS-ACCESS-KEY", "AWS_ACCESS_KEY", r"\bAKIA[0-9A-Z]{16}\b", 0.95),
    _secret(
        "SEC-AWS-SECRET", "AWS_SECRET_KEY",
        r"aws_secret_access_key\s*['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}\b", 0.95,
    ),
    _secret(
        "SEC-AWS-SESSION-TOKEN", "AWS_SESSION_TOKEN",
        r"\bFQoGZXIvYXdz[A-Za-z0-9+/=]{20,}", 0.90,
    ),
    # GitHub clásico: el prefijo es distintivo; se aceptan 20 o más
    # caracteres tras él (el formato real trae 36, pero hay
    # fixtures y tokens recortados con menos; el prefijo basta).
    _secret(
        "SEC-GITHUB-TOKEN", "GITHUB_TOKEN",
        r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", 0.95,
    ),
    _secret(
        "SEC-GITHUB-FINE-PAT", "GITHUB_PAT",
        r"\bgithub_pat_[A-Za-z0-9_]{22,}\b", 0.95,
    ),
    _secret("SEC-GITLAB-PAT", "GITLAB_TOKEN", r"\bglpat-[A-Za-z0-9_\-]{20}\b", 0.95),
    _secret(
        "SEC-GITLAB-RUNNER", "GITLAB_RUNNER_TOKEN",
        r"\bglrt-[A-Za-z0-9_\-]{20}\b", 0.90,
    ),
    # El token de configuración (xoxe.xoxp-...) va antes que el
    # genérico de Slack: si no, el genérico casaría el "xoxp-..."
    # interior y el específico quedaría descartado por solapamiento.
    _secret(
        "SEC-SLACK-CONFIG-TOKEN", "SLACK_CONFIG_TOKEN",
        r"\bxoxe\.xoxp-[A-Za-z0-9-]{10,}\b", 0.95,
    ),
    _secret(
        "SEC-SLACK-TOKEN", "SLACK_TOKEN",
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", 0.95,
    ),
    _secret(
        "SEC-SLACK-WEBHOOK", "SLACK_WEBHOOK",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", 0.95,
    ),
    _secret(
        "SEC-STRIPE-LIVE", "STRIPE_KEY",
        r"\b[rs]k_live_[A-Za-z0-9]{16,}\b", 0.95,
    ),
    _secret(
        "SEC-STRIPE-TEST", "STRIPE_TEST_KEY",
        r"\bsk_test_[A-Za-z0-9]{16,}\b", 0.85,
    ),
    _secret(
        "SEC-OPENAI-KEY", "OPENAI_KEY",
        r"\bsk-(?:proj-)?[A-Za-z0-9]{20,}\b", 0.90,
    ),
    _secret(
        "SEC-ANTHROPIC-KEY", "ANTHROPIC_KEY",
        r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b", 0.95,
    ),
    _secret(
        "SEC-GOOGLE-API-KEY", "GOOGLE_API_KEY",
        r"\bAIza[0-9A-Za-z\-_]{35}\b", 0.95,
    ),
    _secret(
        "SEC-JWT", "JWT",
        r"\beyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b", 0.95,
    ),
    _secret(
        "SEC-PEM-PRIVATE-KEY", "PRIVATE_KEY",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----", 0.95,
    ),
    _secret(
        "SEC-BEARER-TOKEN", "BEARER_TOKEN",
        r"\bBearer\s+[A-Za-z0-9\-_\.]{20,}", 0.95,
    ),
    _secret(
        "SEC-BASIC-AUTH", "BASIC_AUTH",
        r"\bBasic\s+[A-Za-z0-9+/=]{10,}", 0.90,
    ),
    _secret(
        "SEC-SENDGRID-KEY", "SENDGRID_KEY",
        r"\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b", 0.95,
    ),
    _secret(
        "SEC-MAILCHIMP-KEY", "MAILCHIMP_KEY",
        r"\b[0-9a-f]{32}-us\d{1,2}\b", 0.90,
    ),
    _secret(
        "SEC-DISCORD-TOKEN", "DISCORD_TOKEN",
        r"\b[MN][A-Za-z0-9]{23}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27,}\b", 0.95,
    ),
    _secret(
        "SEC-TELEGRAM-BOT-TOKEN", "TELEGRAM_TOKEN",
        r"\b\d{8,10}:[A-Za-z0-9\-_]{35}\b", 0.95,
    ),
    _secret(
        "SEC-SQUARE-TOKEN", "SQUARE_TOKEN",
        r"\bsq0(?:atp|csp)-[A-Za-z0-9\-_]{22}\b", 0.90,
    ),
    _secret(
        "SEC-PAYPAL-BRAINTREE", "BRAINTREE_TOKEN",
        r"access_token\$production\$[A-Za-z0-9]{16}\$[A-Za-z0-9]{32}", 0.90,
    ),
    _secret(
        "SEC-AGE-SECRET-KEY", "AGE_SECRET_KEY",
        r"\bAGE-SECRET-KEY-1[A-Z0-9]{58}\b", 0.95,
    ),
    _secret("SEC-HF-TOKEN", "HF_TOKEN", r"\bhf_[A-Za-z0-9]{34}\b", 0.95),
    _secret("SEC-NPM-TOKEN", "NPM_TOKEN", r"\bnpm_[A-Za-z0-9]{36}\b", 0.95),
    _secret(
        "SEC-PYPI-TOKEN", "PYPI_TOKEN",
        r"\bpypi-[A-Za-z0-9\-_]{20,}\b", 0.95,
    ),
    _secret("SEC-TWILIO-SID", "TWILIO_SID", r"\bAC[0-9a-f]{32}\b", 0.90),
    _secret(
        "SEC-LINEAR-KEY", "LINEAR_KEY",
        r"\blin_api_[A-Za-z0-9]{40}\b", 0.95,
    ),
    _secret(
        "SEC-NOTION-SECRET", "NOTION_SECRET",
        r"\bsecret_[A-Za-z0-9]{43}\b", 0.90,
    ),
    _secret("SEC-VAULT-TOKEN", "VAULT_TOKEN", r"\bhvs\.[A-Za-z0-9]{24}\b", 0.90),
    _secret(
        "SEC-DOPPLER-TOKEN", "DOPPLER_TOKEN",
        r"\bdp\.st\.[a-z]{3}\.[A-Za-z0-9]{43}\b", 0.90,
    ),
    _secret(
        "SEC-SENTRY-DSN", "SENTRY_DSN",
        r"https://[0-9a-f]{32}@o[0-9]+\.ingest\.sentry\.io/\d+", 0.90,
    ),
    _secret(
        "SEC-DATABRICKS-TOKEN", "DATABRICKS_TOKEN",
        r"\bdapi[A-Za-z0-9]{32}\b", 0.90,
    ),
    _secret(
        "SEC-SHOPIFY-ACCESS-TOKEN", "SHOPIFY_TOKEN",
        r"\bshpat_[0-9a-f]{32}\b", 0.95,
    ),
    _secret(
        "SEC-SHOPIFY-SHARED-SECRET", "SHOPIFY_SECRET",
        r"\bshppa_[0-9a-f]{32}\b", 0.95,
    ),
    _secret(
        "SEC-DIGITALOCEAN-TOKEN", "DIGITALOCEAN_TOKEN",
        r"\bdop_v1_[0-9a-f]{64}\b", 0.95,
    ),
    _secret(
        "SEC-AZURE-ACCOUNT-KEY", "AZURE_KEY",
        r"AccountKey=[A-Za-z0-9+/=]{40,}", 0.95,
    ),
    _secret(
        "SEC-GCP-SERVICE-ACCOUNT", "GCP_SERVICE_ACCOUNT",
        r'"type"\s*:\s*"service_account"', 0.90,
    ),
    # URL de base de datos con credenciales: va antes del email,
    # porque "usuario:clave@host" también parecería un email.
    _secret(
        "SEC-DB-URL", "DATABASE_URL",
        r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^\s]*:[^\s]*@[^\s]+\b",
        0.90,
    ),
    # Tarjeta: el formato solo no basta; se exige Luhn válido.
    _secret(
        "SEC-CREDIT-CARD", "CREDIT_CARD",
        r"(?<!\d)(?:\d[ -]?){13,19}(?![ -]?\d)",
        0.95, needs_luhn=True,
    ),
    # ------------------------------------------------------------------
    # Patrones genéricos (van los últimos; ver docstring del módulo).
    # ------------------------------------------------------------------
    _secret(
        "SEC-PASSWORD", "PASSWORD",
        r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*['\"]?\S{4,}", 0.90,
    ),
    _secret(
        "SEC-API-KEY-ASSIGN", "API_KEY",
        r"(?i)\bapi[_-]?key\s*[:=]\s*['\"]?\S{8,}", 0.90,
    ),
    _secret(
        "SEC-TOKEN-ASSIGN", "TOKEN",
        r"(?i)\b(?:access[_-]?token|auth[_-]?token|token)\s*[:=]\s*['\"]?\S{8,}",
        0.90,
    ),
    _secret(
        "SEC-SECRET-ASSIGN", "SECRET",
        r"(?i)\b(?:client[_-]?secret|secret)\s*[:=]\s*['\"]?\S{8,}", 0.90,
    ),
    _secret(
        "SEC-PRIVATE-KEY-ASSIGN", "PRIVATE_KEY",
        r"(?i)\bprivate[_-]?key\s*[:=]\s*['\"]?\S{8,}", 0.90,
    ),
    _secret(
        "SEC-EMAIL", "EMAIL",
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", 0.85,
    ),
    _secret(
        "SEC-PHONE-INTL", "PHONE",
        r"\+\d{1,3}[\s.-]?\d[\d\s.-]{7,14}\d\b", 0.85,
    ),
    _secret(
        "SEC-PHONE-NA", "PHONE",
        r"\(\d{3}\)\s*\d{3}[-. ]\d{4}\b", 0.85,
    ),
    _secret("SEC-SSN", "SSN", r"\b\d{3}-\d{2}-\d{4}\b", 0.90),
    # DNI peruano (Fase 10, H-A8): 8 dígitos, pero SOLO cuando van
    # precedidos de la palabra "DNI". Ocho dígitos sueltos son
    # demasiado genéricos (pedidos, importes, códigos) y darían
    # falsos positivos en casi cualquier texto de negocio; con el
    # anclaje "DNI" el patrón es preciso. Sin la palabra, el DNI
    # no se detecta (limitación documentada).
    _secret(
        "SEC-DNI-PE", "DNI",
        r"(?i)\bDNI\s*[:#]?\s*\d{8}\b", 0.90,
    ),
]


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

def _luhn_ok(digits: str) -> bool:
    """True si la cadena de dígitos pasa la comprobación de Luhn."""
    digits = re.sub(r"\D", "", digits)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        digit = int(char)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _shannon_entropy(text: str) -> float:
    """Entropía de Shannon del texto, en bits por carácter."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _overlaps(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    """True si [start, end) se solapa con algún span ya registrado."""
    return any(start < span_end and span_start < end for span_start, span_end in spans)


def _high_entropy_tokens(text: str):
    """Tokens largos de alta entropía con sus spans.

    Un token es una racha de 20 o más caracteres de los que suelen
    formar secretos (letras, dígitos, ``+``, ``/``, ``-``, ``_``,
    ``=``). Los hashes hexadecimales quedan fuera por diseño: su
    entropía máxima es 4.0 bits/car, por debajo del umbral.
    """
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0)
        if _shannon_entropy(token) >= ENTROPY_THRESHOLD:
            yield token, match.start(), match.end()


# ---------------------------------------------------------------------------
# Escaneo y enmascarado
# ---------------------------------------------------------------------------

def scan_secrets(text: str) -> list[Finding]:
    """Escanea un texto: patrones conocidos y después entropía.

    Cada patrón reporta como mucho un hallazgo por coincidencia; las
    coincidencias que se solapan con una ya registrada se descartan
    (gana el patrón más específico, que va primero en la lista).
    Los ``matched_text`` salen ya enmascarados.
    """
    findings: list[Finding] = []
    spans: list[tuple[int, int]] = []
    for pattern in SECRET_PATTERNS:
        for match in pattern.regex.finditer(text):
            start, end = match.span()
            if _overlaps(start, end, spans):
                continue
            if pattern.needs_luhn and not _luhn_ok(match.group(0)):
                continue
            spans.append((start, end))
            findings.append(
                Finding(
                    layer="secrets",
                    pattern_id=pattern.pattern_id,
                    confidence=pattern.confidence,
                    message=f"Posible secreto detectado ({pattern.label}).",
                    blocking=pattern.blocking,
                    matched_text=f"[REDACTED:{pattern.label}]",
                )
            )
    for _token, start, end in _high_entropy_tokens(text):
        if _overlaps(start, end, spans):
            continue
        spans.append((start, end))
        findings.append(
            Finding(
                layer="secrets",
                pattern_id="SEC-HIGH-ENTROPY",
                confidence=0.6,
                message=(
                    "Token de alta entropía: podría ser un secreto sin "
                    "formato conocido (aviso, no bloquea)."
                ),
                blocking=False,
                matched_text="[REDACTED:HIGH_ENTROPY]",
            )
        )
    return findings


def mask_secrets(text: str) -> str:
    """Reemplaza cada secreto por ``[REDACTED:<TIPO>]``.

    Aplica los patrones conocidos en orden (los específicos primero)
    y después enmascara los tokens de alta entropía que queden. Es
    idempotente: enmascarar un texto ya enmascarado no lo cambia.
    """
    masked = text
    for pattern in SECRET_PATTERNS:
        def _replace(match: re.Match[str], _pattern: SecretPattern = pattern) -> str:
            if _pattern.needs_luhn and not _luhn_ok(match.group(0)):
                return match.group(0)
            return f"[REDACTED:{_pattern.label}]"

        masked = pattern.regex.sub(_replace, masked)

    def _replace_entropy(match: re.Match[str]) -> str:
        if _shannon_entropy(match.group(0)) >= ENTROPY_THRESHOLD:
            return "[REDACTED:HIGH_ENTROPY]"
        return match.group(0)

    return _TOKEN_RE.sub(_replace_entropy, masked)
