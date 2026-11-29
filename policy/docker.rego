# Politica OPA (Conftest) para Dockerfiles.
#
#   deny -> BLOQUEA: conftest termina con codigo 1 y el job de CI falla.
#   warn -> ADVIERTE: se muestra en el log pero no detiene el pipeline.
#
# Entrada: conftest convierte el Dockerfile en una lista de instrucciones:
#   [{"Cmd": "from", "Value": ["python:3.12-slim"]}, {"Cmd": "user", "Value": ["app"]}, ...]
package main

import rego.v1

# --- datos derivados ---------------------------------------------------------
from_images contains img if {
	some instr in input
	instr.Cmd == "from"
	img := instr.Value[0]
}

user_values := [u |
	some instr in input
	instr.Cmd == "user"
	u := instr.Value[0]
]

is_root(u) if u == "root"

is_root(u) if u == "0"

is_root(u) if startswith(u, "root:")

is_root(u) if startswith(u, "0:")

# --- reglas de BLOQUEO -------------------------------------------------------

# D1: el contenedor no debe ejecutarse como root (privilegio minimo, CIS Docker 4.1)
deny contains msg if {
	count(user_values) == 0
	msg := "DENY D1: el Dockerfile no define USER; el contenedor se ejecutaria como root"
}

deny contains msg if {
	count(user_values) > 0
	last := user_values[count(user_values) - 1]
	is_root(last)
	msg := sprintf("DENY D1: el usuario final del contenedor es '%s' (root)", [last])
}

# D2: la imagen base debe tener version explicita (no 'latest' ni sin etiqueta)
deny contains msg if {
	some img in from_images
	endswith(img, ":latest")
	msg := sprintf("DENY D2: la imagen base '%s' usa la etiqueta 'latest'", [img])
}

deny contains msg if {
	some img in from_images
	not contains(img, ":")
	not contains(img, "@")
	lower(img) != "scratch"
	msg := sprintf("DENY D2: la imagen base '%s' no fija version", [img])
}

# D3: no instalar dependencias Python sin verificacion de hashes
deny contains msg if {
	some instr in input
	instr.Cmd == "run"
	cmd := concat(" ", instr.Value)
	contains(cmd, "pip install")
	contains(cmd, "-r ")
	not contains(cmd, "--require-hashes")
	msg := "DENY D3: 'pip install -r' sin --require-hashes"
}

# --- ADVERTENCIAS (no bloquean) ---------------------------------------------

# W1: se recomienda HEALTHCHECK
warn contains msg if {
	not has_cmd("healthcheck")
	msg := "WARN W1: el Dockerfile no define HEALTHCHECK"
}

# W2: se recomienda fijar la imagen base por digest (@sha256:...)
warn contains msg if {
	some img in from_images
	not contains(img, "@sha256:")
	lower(img) != "scratch"
	msg := sprintf("WARN W2: la imagen base '%s' no esta fijada por digest", [img])
}

has_cmd(name) if {
	some instr in input
	instr.Cmd == name
}
