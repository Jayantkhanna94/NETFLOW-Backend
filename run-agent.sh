#!/usr/bin/env bash
# Run on a computer you want to monitor. Usage: ./run-agent.sh http://BACKEND-IP:8080
# Set NETFLOW_AGENT_TOKEN first (same value as on the backend).
cd "$(dirname "$0")"
mkdir -p out
javac --release 17 -d out -sourcepath src src/com/netflow/Agent.java || exit 1
java -cp out com.netflow.Agent "$@"
