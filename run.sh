#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
javac --release 17 -d out -sourcepath src src/com/netflow/Main.java
exec java -cp "out:lib/*" com.netflow.Main
