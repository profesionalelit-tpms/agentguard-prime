# Generado automáticamente desde policies/*.yaml por gateway.policies.rego.
# NO editar a mano: se regenera con `python -m gateway.policies.cli`.
# Semántica: deny gana sobre allow; sin regla que case, denegación por defecto.
# Entrada (input): tenant, agent, roles (lista), tool, resource.

package agentguard

default allow = false
default deny = false
default require_approval = false

# tenant "acme" (mode: observe)

# regla ventas-echo (allow): agente agente-ventas / herramienta echo / recurso * — El agente de ventas puede usar echo libremente.
allow if {
	not deny
	input.tenant == "acme"
	input.agent == "agente-ventas"
	input.tool == "echo"
}

# regla ventas-readfile-aprobacion (allow): agente agente-ventas / herramienta read_file / recurso * — read_file es sensible: exige aprobación humana.
allow if {
	not deny
	input.tenant == "acme"
	input.agent == "agente-ventas"
	input.tool == "read_file"
}

# regla ventas-readfile-aprobacion (requiere aprobación): agente agente-ventas / herramienta read_file / recurso * — read_file es sensible: exige aprobación humana.
require_approval if {
	allow
	input.tenant == "acme"
	input.agent == "agente-ventas"
	input.tool == "read_file"
}

# regla ventas-crear-pedido (allow): agente agente-ventas / herramienta crear_pedido / recurso * — El agente de ventas puede crear pedidos (checkout completo).
allow if {
	not deny
	input.tenant == "acme"
	input.agent == "agente-ventas"
	input.tool == "crear_pedido"
}

# regla ventas-consultar-stock (allow): agente agente-ventas / herramienta consultar_stock / recurso * — El agente de ventas puede consultar el stock.
allow if {
	not deny
	input.tenant == "acme"
	input.agent == "agente-ventas"
	input.tool == "consultar_stock"
}

# regla ventas-consultar-pedido (allow): agente agente-ventas / herramienta consultar_pedido / recurso * — El agente de ventas puede consultar el estado de un pedido.
allow if {
	not deny
	input.tenant == "acme"
	input.agent == "agente-ventas"
	input.tool == "consultar_pedido"
}

# regla ventas-enviar-pedido (allow): agente agente-ventas / herramienta enviar_pedido / recurso * — enviar_pedido es sensible: despacha mercancía, exige aprobación humana.
allow if {
	not deny
	input.tenant == "acme"
	input.agent == "agente-ventas"
	input.tool == "enviar_pedido"
}

# regla ventas-enviar-pedido (requiere aprobación): agente agente-ventas / herramienta enviar_pedido / recurso * — enviar_pedido es sensible: despacha mercancía, exige aprobación humana.
require_approval if {
	allow
	input.tenant == "acme"
	input.agent == "agente-ventas"
	input.tool == "enviar_pedido"
}
