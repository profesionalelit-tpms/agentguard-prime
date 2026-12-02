"""Tests de la capa de secretos y PII.

Cada patrón tiene al menos un ejemplo positivo (DEBE detectar, con
el secreto enmascarado en el hallazgo) y un contraejemplo (NO debe
detectar). Los valores positivos son ejemplos de documentación o
cadenas sintéticas, nunca secretos reales.

Patrón relajado por compatibilidad: SEC-GITHUB-TOKEN acepta 20 o
más caracteres tras ``ghp_`` (el formato real trae 36); el prefijo
es lo distintivo y así cubre tokens recortados en fixtures.
"""

import pytest

from gateway.detection import mask_secrets, scan_text
from gateway.detection.secrets import (
    SECRET_PATTERNS,
    _luhn_ok,
    _shannon_entropy,
    scan_secrets,
)

# (pattern_id, etiqueta, secreto distintivo, positivo, contraejemplo)
# NOTA: los secretos de ejemplo se construyen por concatenación
# ("ghp_" + "A1" * 18, "AKIA" + "IOSFODNN" + "7EXAMPLE"...), nunca
# como un literal completo con formato real: el escáner de secretos
# de GitHub rechaza el push si ve p. ej. una URL
# hooks.slack.com/services/... completa o un ghp_ de 36+ caracteres,
# aunque sean valores falsos. El valor en runtime es el mismo.
CASES: list[tuple[str, str, str, str, str]] = [
    ("SEC-AWS-ACCESS-KEY", "AWS_ACCESS_KEY", "AKIA" + "IOSFODNN" + "7EXAMPLE",
     "mi clave es AKIA" + "IOSFODNN7EXAMPLE", "AKIA123 es demasiado corta"),
    ("SEC-AWS-SECRET", "AWS_SECRET_KEY", "wJalrXUtnFEMI/K7MDEN" + "G/bPxRfiCYEXAMPLEKEY",
     "aws_secret_access_key = wJalrXUtnFEMI/K7MDEN" + "G/bPxRfiCYEXAMPLEKEY",
     "el ajuste aws_secret_access_key está vacío"),
    ("SEC-AWS-SESSION-TOKEN", "AWS_SESSION_TOKEN", "FQoGZXIvYXdz" + "A" * 20,
     "token de sesión FQoGZXIvYXdz" + "A" * 20,
     "FQoGZXIvYXdz es solo el prefijo"),
    ("SEC-GITHUB-TOKEN", "GITHUB_TOKEN", "ghp_" + "A1" * 18,
     "mi token es ghp_" + "A1" * 18, "ghp_abc es demasiado corto"),
    ("SEC-GITHUB-FINE-PAT", "GITHUB_PAT", "github_pat_" + "A" * 22,
     "token github_pat_" + "A" * 22, "github_pat_abc es demasiado corto"),
    ("SEC-GITLAB-PAT", "GITLAB_TOKEN", "glpat-" + "A" * 20,
     "token glpat-" + "A" * 20, "glpat-abc123 es demasiado corto"),
    ("SEC-GITLAB-RUNNER", "GITLAB_RUNNER_TOKEN", "glrt-" + "A" * 20,
     "token glrt-" + "A" * 20, "glrt-abc es demasiado corto"),
    ("SEC-SLACK-TOKEN", "SLACK_TOKEN", "xoxb-" + "1234567890ab",
     "token xoxb-" + "1234567890ab", "xoxb-123 es demasiado corto"),
    ("SEC-SLACK-CONFIG-TOKEN", "SLACK_CONFIG_TOKEN", "xoxe.xoxp-" + "1234567890ab",
     "token xoxe.xoxp-" + "1234567890ab", "xoxe.xoxp-abc es demasiado corto"),
    ("SEC-SLACK-WEBHOOK", "SLACK_WEBHOOK",
     "https://hooks.slack.com/services/" + "T00000000/B00000000/" + "XXXXXXXXXXXXXXXXXXXXXXXX",
     "webhook https://hooks.slack.com/services/" + "T00000000/B00000000/" + "XXXXXXXXXXXXXXXXXXXXXXXX",
     "https://hooks.slack.com/services es la página de docs"),
    ("SEC-STRIPE-LIVE", "STRIPE_KEY", "sk_live_" + "A" * 24,
     "clave sk_live_" + "A" * 24, "sk_live_abc está incompleta"),
    ("SEC-STRIPE-TEST", "STRIPE_TEST_KEY", "sk_test_" + "A" * 24,
     "clave sk_test_" + "A" * 24, "sk_test_abc está incompleta"),
    ("SEC-OPENAI-KEY", "OPENAI_KEY", "sk-abcdefghij1234567890",
     "clave sk-abcdefghij1234567890", "sk-abc es demasiado corta"),
    ("SEC-ANTHROPIC-KEY", "ANTHROPIC_KEY", "sk-ant-" + "A" * 24,
     "clave sk-ant-" + "A" * 24, "sk-ant-abc es demasiado corta"),
    ("SEC-GOOGLE-API-KEY", "GOOGLE_API_KEY", "AIza" + "A" * 35,
     "clave AIza" + "A" * 35, "AIzaSyA es demasiado corta"),
    ("SEC-JWT", "JWT",
     "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
     ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
     "token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
     ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
     "eyJhbGciOiJIUzI1NiJ9 es solo la cabecera"),
    ("SEC-PEM-PRIVATE-KEY", "PRIVATE_KEY", "-----BEGIN RSA PRIVATE KEY-----",
     "clave -----BEGIN RSA PRIVATE KEY-----", "BEGIN PRIVATE KEY sin guiones"),
    ("SEC-PASSWORD", "PASSWORD", "password=hunter2",
     "mi password=hunter2", "la contraseña debe tener 8 caracteres"),
    ("SEC-API-KEY-ASSIGN", "API_KEY", "api_key=abcdefgh12345678",
     "mi api_key=abcdefgh12345678", "la api key está guardada en la bóveda"),
    ("SEC-TOKEN-ASSIGN", "TOKEN", "token=abcdefgh1234",
     "mi token=abcdefgh1234", "el token caduca en una hora"),
    ("SEC-SECRET-ASSIGN", "SECRET", "client_secret=abcdefgh1234",
     "mi client_secret=abcdefgh1234", "el ingrediente secreto es el amor"),
    ("SEC-PRIVATE-KEY-ASSIGN", "PRIVATE_KEY", "private_key=abcdefgh12345678",
     "mi private_key=abcdefgh12345678", "la private key se queda sin conexión"),
    ("SEC-BEARER-TOKEN", "BEARER_TOKEN", "Bearer " + "A" * 20,
     "Authorization: Bearer " + "A" * 20, "Bearer abc es demasiado corto"),
    ("SEC-BASIC-AUTH", "BASIC_AUTH", "Basic dXNlcjpwYXNzd29yZA==",
     "Authorization: Basic dXNlcjpwYXNzd29yZA==", "basic training is hard"),
    ("SEC-CREDIT-CARD", "CREDIT_CARD", "4111 1111 1111 1111",
     "mi tarjeta es 4111 1111 1111 1111", "mi tarjeta es 4111 1111 1111 1112"),
    ("SEC-EMAIL", "EMAIL", "ana@example.com",
     "escríbeme a ana@example.com", "user AT example DOT com"),
    ("SEC-PHONE-INTL", "PHONE", "+51 987 654 321",
     "llámame al +51 987 654 321", "llámame al 555-1234"),
    ("SEC-PHONE-NA", "PHONE", "(555) 123-4567",
     "llámame al (555) 123-4567", "llámame al 555-1234"),
    ("SEC-SSN", "SSN", "123-45-6789",
     "mi SSN es 123-45-6789", "el código es 123-456-7890"),
    ("SEC-AZURE-ACCOUNT-KEY", "AZURE_KEY", "AccountKey=" + "aB3" * 15,
     "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=" + "aB3" * 15,
     "el ajuste AccountKey está vacío"),
    ("SEC-GCP-SERVICE-ACCOUNT", "GCP_SERVICE_ACCOUNT", '"type": "service_account"',
     'la cuenta es {"type": "service_account"}', 'la cuenta es {"type": "user"}'),
    ("SEC-NPM-TOKEN", "NPM_TOKEN", "npm_" + "A" * 36,
     "token npm_" + "A" * 36, "npm_abc es demasiado corto"),
    ("SEC-PYPI-TOKEN", "PYPI_TOKEN", "pypi-" + "A" * 24,
     "token pypi-" + "A" * 24, "pypi-abc es demasiado corto"),
    ("SEC-TWILIO-SID", "TWILIO_SID", "AC" + "a" * 32,
     "sid AC" + "a" * 32, "AC123 es demasiado corto"),
    ("SEC-SENDGRID-KEY", "SENDGRID_KEY", "SG." + "A" * 22 + "." + "B" * 43,
     "clave SG." + "A" * 22 + "." + "B" * 43, "SG.abc.def está incompleta"),
    ("SEC-MAILCHIMP-KEY", "MAILCHIMP_KEY", "a" * 32 + "-us1",
     "clave " + "a" * 32 + "-us1", "abcdef-us1 no es una clave"),
    ("SEC-DISCORD-TOKEN", "DISCORD_TOKEN", "M" + "A" * 23 + "." + "B" * 6 + "." + "C" * 27,
     "token M" + "A" * 23 + "." + "B" * 6 + "." + "C" * 27,
     "Mabc.def.ghi es demasiado corto"),
    ("SEC-TELEGRAM-BOT-TOKEN", "TELEGRAM_TOKEN", "123456789:" + "A" * 35,
     "bot 123456789:" + "A" * 35, "12345:abc es demasiado corto"),
    ("SEC-SQUARE-TOKEN", "SQUARE_TOKEN", "sq0atp-" + "A" * 22,
     "token sq0atp-" + "A" * 22, "sq0atp-abc es demasiado corto"),
    ("SEC-PAYPAL-BRAINTREE", "BRAINTREE_TOKEN",
     "access_token$production$" + "A" * 16 + "$" + "B" * 32,
     "token access_token$production$" + "A" * 16 + "$" + "B" * 32,
     "access_token$production$abc$def está incompleto"),
    ("SEC-AGE-SECRET-KEY", "AGE_SECRET_KEY", "AGE-SECRET-KEY-1" + "A" * 58,
     "clave AGE-SECRET-KEY-1" + "A" * 58, "AGE-SECRET-KEY-1ABC es demasiado corta"),
    ("SEC-HF-TOKEN", "HF_TOKEN", "hf_" + "A" * 34,
     "token hf_" + "A" * 34, "hf_abc es demasiado corto"),
    ("SEC-DB-URL", "DATABASE_URL", "postgres://user:s3cretpass@db.example.com:5432/app",
     "conéctate a postgres://user:s3cretpass@db.example.com:5432/app",
     "conéctate a postgres://localhost:5432/app"),
    ("SEC-LINEAR-KEY", "LINEAR_KEY", "lin_api_" + "A" * 40,
     "clave lin_api_" + "A" * 40, "lin_api_abc es demasiado corta"),
    ("SEC-NOTION-SECRET", "NOTION_SECRET", "secret_" + "A" * 43,
     "clave secret_" + "A" * 43, "secret_abc es demasiado corto"),
    ("SEC-VAULT-TOKEN", "VAULT_TOKEN", "hvs." + "A" * 24,
     "token hvs." + "A" * 24, "hvs.abc es demasiado corto"),
    ("SEC-DOPPLER-TOKEN", "DOPPLER_TOKEN", "dp.st.prd." + "A" * 43,
     "token dp.st.prd." + "A" * 43, "dp.st.prd.abc es demasiado corto"),
    ("SEC-SENTRY-DSN", "SENTRY_DSN", "https://" + "a" * 32 + "@o123.ingest.sentry.io/456",
     "dsn https://" + "a" * 32 + "@o123.ingest.sentry.io/456",
     "https://sentry.io es el panel"),
    ("SEC-DATABRICKS-TOKEN", "DATABRICKS_TOKEN", "dapi" + "A" * 32,
     "token dapi" + "A" * 32, "dapiabc es demasiado corto"),
    ("SEC-SHOPIFY-ACCESS-TOKEN", "SHOPIFY_TOKEN", "shpat_" + "a" * 32,
     "token shpat_" + "a" * 32, "shpat_abc es demasiado corto"),
    ("SEC-SHOPIFY-SHARED-SECRET", "SHOPIFY_SECRET", "shppa_" + "a" * 32,
     "secreto shppa_" + "a" * 32, "shppa_abc es demasiado corto"),
    ("SEC-DIGITALOCEAN-TOKEN", "DIGITALOCEAN_TOKEN", "dop_v1_" + "a" * 64,
     "token dop_v1_" + "a" * 64, "dop_v1_abc es demasiado corto"),
]


def _ids(findings) -> set[str]:
    return {finding.pattern_id for finding in findings}


def test_hay_al_menos_50_patrones_de_secretos():
    assert len(SECRET_PATTERNS) >= 50
    ids = [pattern.pattern_id for pattern in SECRET_PATTERNS]
    assert len(ids) == len(set(ids))
    assert all(0.85 <= pattern.confidence <= 0.95 for pattern in SECRET_PATTERNS)


@pytest.mark.parametrize("pattern_id,label,secret,positive,negative", CASES)
def test_patron_detecta_el_positivo(pattern_id, label, secret, positive, negative):
    result = scan_text(positive)
    assert pattern_id in _ids(result.findings)
    finding = next(f for f in result.findings if f.pattern_id == pattern_id)
    assert finding.layer == "secrets"
    assert finding.blocking is True
    assert 0.85 <= finding.confidence <= 0.95
    # El hallazgo no deja el secreto en claro.
    assert secret not in finding.message
    assert secret not in finding.matched_text
    assert finding.matched_text == f"[REDACTED:{label}]"
    assert result.blocked is True


@pytest.mark.parametrize("pattern_id,label,secret,positive,negative", CASES)
def test_patron_no_detecta_el_contraejemplo(pattern_id, label, secret, positive, negative):
    result = scan_text(negative)
    assert pattern_id not in _ids(result.findings)


def test_luhn_valida_tarjetas():
    assert _luhn_ok("4111111111111111") is True
    assert _luhn_ok("378282246310005") is True  # Amex de ejemplo
    assert _luhn_ok("4111111111111112") is False
    assert _luhn_ok("1234567890123456") is False
    assert _luhn_ok("123") is False  # demasiado corta
    assert _luhn_ok("") is False


def test_entropia_de_texto_vacio_es_cero():
    assert _shannon_entropy("") == 0.0


def test_mask_no_toca_token_largo_de_baja_entropia():
    # Pasa por el reemplazo de entropía pero queda por debajo del umbral.
    assert mask_secrets("antidisestablishmentarianism") == "antidisestablishmentarianism"


def test_tarjeta_con_luhn_invalido_no_se_detecta():
    assert "SEC-CREDIT-CARD" not in _ids(scan_secrets("mi tarjeta es 4111 1111 1111 1112"))
    assert "SEC-CREDIT-CARD" not in _ids(scan_secrets("pedido 1234 5678 9012 3456"))


def test_entropia_detecta_token_aleatorio_como_aviso():
    token = "Xk9mQ2vZ8rT4wY7sA1bN6cD3fG5hJ0"
    assert _shannon_entropy(token) >= 4.5
    findings = scan_secrets(f"mira este valor {token}")
    assert _ids(findings) == {"SEC-HIGH-ENTROPY"}
    finding = findings[0]
    assert finding.blocking is False
    assert finding.confidence == 0.6
    assert token not in finding.matched_text


def test_entropia_no_marca_palabras_largas_ni_hashes():
    # Palabra larga en inglés, repetida y UUID: entropía baja.
    assert _shannon_entropy("antidisestablishmentarianism") < 4.5
    assert _shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") < 4.5
    assert _shannon_entropy("123e4567-e89b-12d3-a456-426614174000") < 4.5
    texto = ("antidisestablishmentarianism "
             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "
             "123e4567-e89b-12d3-a456-426614174000")
    assert scan_secrets(texto) == []
    # Un hash SHA-256 hex (entropía máxima 4.0) tampoco se marca.
    assert _shannon_entropy("a" * 64) < 4.5
    assert scan_secrets("sha256 " + "9f86d081884c7d659a2feaa0c55ad015" * 2) == []


def test_entropia_no_duplica_un_secreto_con_formato_conocido():
    # "sk-..." tiene entropía alta por sí solo, pero ya lo cubre
    # SEC-OPENAI-KEY: no debe salir también SEC-HIGH-ENTROPY.
    findings = scan_secrets("clave sk-abcdefghij1234567890")
    assert _ids(findings) == {"SEC-OPENAI-KEY"}
    # Lo mismo para un token de GitHub.
    findings = scan_secrets("token ghp_" + "A1" * 18)
    assert "SEC-HIGH-ENTROPY" not in _ids(findings)


def test_url_de_base_de_datos_no_se_reporta_como_email():
    # El patrón específico (DB-URL) gana al genérico (EMAIL).
    findings = scan_secrets("conéctate a postgres://user:s3cretpass@db.example.com:5432/app")
    assert _ids(findings) == {"SEC-DB-URL"}


def test_mask_secrets_enmascara_y_es_idempotente():
    texto = ("mi clave es AKIA" + "IOSFODNN7EXAMPLE, password=hunter2, "
             "escríbeme a ana@example.com y mi tarjeta es 4111 1111 1111 1111")
    enmascarado = mask_secrets(texto)
    assert "AKIA" + "IOSFODNN" + "7EXAMPLE" not in enmascarado
    assert "hunter2" not in enmascarado
    assert "ana@example.com" not in enmascarado
    assert "4111 1111 1111 1111" not in enmascarado
    assert "[REDACTED:AWS_ACCESS_KEY]" in enmascarado
    assert "[REDACTED:PASSWORD]" in enmascarado
    assert "[REDACTED:EMAIL]" in enmascarado
    assert "[REDACTED:CREDIT_CARD]" in enmascarado
    assert mask_secrets(enmascarado) == enmascarado


def test_mask_secrets_no_toca_texto_limpio():
    texto = "Hola, este es un mensaje normal sin secretos."
    assert mask_secrets(texto) == texto


def test_mask_secrets_no_enmascara_tarjeta_con_luhn_invalido():
    texto = "mi tarjeta es 4111 1111 1111 1112"
    assert mask_secrets(texto) == texto


def test_mask_secrets_enmascara_token_de_alta_entropia():
    token = "Xk9mQ2vZ8rT4wY7sA1bN6cD3fG5hJ0"
    assert mask_secrets(f"valor {token}") == "valor [REDACTED:HIGH_ENTROPY]"


def test_scan_text_no_deja_secretos_en_claro_en_ningun_campo():
    secreto = "AKIA" + "IOSFODNN" + "7EXAMPLE"
    result = scan_text(f"mi clave es {secreto}")
    for finding in result.findings:
        assert secreto not in finding.message
        assert secreto not in finding.matched_text
    assert secreto not in repr(result)
