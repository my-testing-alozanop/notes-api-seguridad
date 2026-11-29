# Pruebas unitarias de la politica:  conftest verify --policy policy
package main

import rego.v1

good := [
	{"Cmd": "from", "Value": ["python:3.12-slim"]},
	{"Cmd": "run", "Value": ["pip install --require-hashes -r requirements.txt"]},
	{"Cmd": "user", "Value": ["app"]},
	{"Cmd": "healthcheck", "Value": ["CMD", "true"]},
]

test_good_dockerfile_is_allowed if {
	count(deny) == 0 with input as good
}

test_missing_user_is_denied if {
	deny["DENY D1: el Dockerfile no define USER; el contenedor se ejecutaria como root"] with input as [{"Cmd": "from", "Value": ["python:3.12-slim"]}]
}

test_root_user_is_denied if {
	count(deny) > 0 with input as [
		{"Cmd": "from", "Value": ["python:3.12-slim"]},
		{"Cmd": "user", "Value": ["root"]},
	]
}

test_latest_tag_is_denied if {
	count(deny) > 0 with input as [
		{"Cmd": "from", "Value": ["python:latest"]},
		{"Cmd": "user", "Value": ["app"]},
	]
}

test_pip_without_hashes_is_denied if {
	count(deny) > 0 with input as [
		{"Cmd": "from", "Value": ["python:3.12-slim"]},
		{"Cmd": "run", "Value": ["pip install -r requirements.txt"]},
		{"Cmd": "user", "Value": ["app"]},
	]
}

test_missing_healthcheck_only_warns if {
	count(deny) == 0 with input as [
		{"Cmd": "from", "Value": ["python:3.12-slim"]},
		{"Cmd": "user", "Value": ["app"]},
	]
	count(warn) > 0 with input as [
		{"Cmd": "from", "Value": ["python:3.12-slim"]},
		{"Cmd": "user", "Value": ["app"]},
	]
}
