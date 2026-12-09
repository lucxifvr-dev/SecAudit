#!/usr/bin/env bash
# Abre el panel de SecAudit (Linux / macOS). Para controles completos: sudo ./secaudit.sh
cd "$(dirname "$0")" || exit 1
exec python3 -m secaudit "${@:-gui}"
