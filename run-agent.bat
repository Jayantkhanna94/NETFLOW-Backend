@echo off
REM Run on a computer you want to monitor. Usage: run-agent.bat http://BACKEND-IP:8080
REM Set NETFLOW_AGENT_TOKEN first (same value as on the backend).
cd /d "%~dp0"
if not exist out mkdir out
javac --release 17 -d out -sourcepath src src\com\netflow\Agent.java
if errorlevel 1 exit /b 1
java -cp out com.netflow.Agent %*
