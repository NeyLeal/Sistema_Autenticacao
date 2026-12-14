#!/usr/bin/env bash
set -euo pipefail

export AUTH_DB="${AUTH_DB:-SistemaAutenticacao}"
export AUTH_APP_LOGIN="${AUTH_APP_LOGIN:-sistema_autenticacao_app}"

refuse() {
  echo "$1" >&2
  exit 64
}

name='^[A-Za-z_][A-Za-z0-9_]{0,127}$'

[[ $AUTH_DB =~ $name ]] || refuse "AUTH_DB aceita só letras, números e sublinhado."
[[ $AUTH_APP_LOGIN =~ $name ]] || refuse "AUTH_APP_LOGIN aceita só letras, números e sublinhado."
[[ -n ${AUTH_APP_PASSWORD:-} ]] || refuse "Defina AUTH_APP_PASSWORD."
[[ $AUTH_APP_PASSWORD != *[\'[:cntrl:]]* ]] || refuse "AUTH_APP_PASSWORD não aceita apóstrofo nem caractere de controle."

export SQLCMDPASSWORD=$MSSQL_SA_PASSWORD
exec /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -C -b -I -f 65001 -i "$(dirname "$0")/criar-banco.sql"
