@echo off
cd /d "%~dp0"
if not exist out mkdir out
javac --release 17 -d out -sourcepath src src\com\netflow\Main.java
if errorlevel 1 exit /b 1
java -cp "out;lib\*" com.netflow.Main
