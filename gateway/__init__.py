"""AgentGuard Prime — paquete del gateway.

El gateway corre como paquete (`uvicorn gateway.main:app`) tanto en
local como en Docker, para que los imports absolutos (`from gateway.tokens
import ...`) funcionen igual en todos los entornos.
"""
