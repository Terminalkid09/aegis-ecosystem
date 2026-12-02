@echo off
setlocal EnableDelayedExpansion
title Aegis XDR / SIEM Ecosystem Manager

set "ROOT=%~dp0"
cd /d "%ROOT%"

set "GREEN=[92m"
set "CYAN=[96m"
set "RED=[91m"
set "PURPLE=[95m"
set "YELLOW=[93m"
set "RESET=[0m"

:: `aegis.bat agents batch` : usato dal rilancio elevato, evita il pause finale.
if /i "%~2"=="batch" set "AEGIS_BATCH=1"

if /i "%~1"=="start" goto start_platform
if /i "%~1"=="pilot" goto pilot
if /i "%~1"=="stop" goto stop
if /i "%~1"=="clean" goto clean_db
if /i "%~1"=="install" goto install

:menu
cls
echo  %CYAN%========================================================================%RESET%
echo  %PURPLE%                    AEGIS SIEM / XDR COMMAND CENTER %RESET%
echo  %CYAN%========================================================================%RESET%
echo.
echo  %GREEN%[1]%RESET% Start Backend (Docker) + Frontend (npm start)
echo  %GREEN%[P]%RESET% Pilot: platform + agents + verify (one command)
echo  %GREEN%[3]%RESET% Stop All Services (Docker)
echo  %GREEN%[4]%RESET% Clean Database (Wipes DB to apply new schemas)
echo  %GREEN%[5]%RESET% View Agent Logs
echo  %RED%[6] Exit%RESET%
echo.
if defined AI_PROFILE (
    echo  %GREEN%  [AI] Locale ON - !AEGIS_MODEL!%RESET%
) else (
    echo  %YELLOW%  [AI] Locale OFF - per attivarla: set AEGIS_WITH_AI=1%RESET%
)
echo.
set /p choice="Select an option: "

if "%choice%"=="1" goto start_platform
if /i "%choice%"=="p" goto pilot
if "%choice%"=="3" goto stop
if "%choice%"=="4" goto clean_db
if "%choice%"=="5" goto view_logs
if "%choice%"=="6" exit /b 0
goto menu

:install
echo.
echo  %CYAN%[*] Installing Frontend dependencies...%RESET%
cd /d "%ROOT%frontend" && call npm install
if errorlevel 1 (
    echo  %RED%[!] npm install failed.%RESET%
    call :maybe_pause
    goto menu_or_exit
)
cd /d "%ROOT%"
echo  %GREEN%[+] Frontend dependencies installed.%RESET%
call :maybe_pause
goto menu_or_exit

:start_platform
echo.
echo  %PURPLE%[*] Starting Aegis Backend (Docker Compose)...%RESET%
cd /d "%ROOT%"

:: AI locale opzionale. Il container Ollama resta in RAM (~850MB) e in CPU
:: anche a riposo: la detection di Aegis NON ne ha bisogno (le regole sono
:: deterministiche). Avvio leggero di default; per l'AI locale:
::   set AEGIS_WITH_AI=1  &&  aegis.bat start
:: con modello a scelta (anche diversi GB, se il tuo hardware regge):
::   set AEGIS_MODEL=qwen2.5:14b
:: Per puntare a un server Ollama potente in rete invece del container locale,
:: imposta OLLAMA_URL nel .env (es. http://192.168.1.50:11434/api/generate).
set "AI_PROFILE="
if /i "%AEGIS_WITH_AI%"=="1" set "AI_PROFILE=--profile ollama"
if not defined AEGIS_MODEL set "AEGIS_MODEL=llama3"
if defined AI_PROFILE (
    echo  %GREEN%  [+] AI locale: ON - profilo ollama, modello !AEGIS_MODEL!%RESET%
) else (
    echo  %YELLOW%  [i] AI locale: OFF - avvio leggero. Attivabile con: set AEGIS_WITH_AI=1%RESET%
)

call docker compose !AI_PROFILE! up -d
if errorlevel 1 (
    echo  %RED%[!] Docker Compose returned an error. Check for port conflicts or missing images.%RESET%
    echo  %YELLOW%[*] Attempting to continue anyway...%RESET%
)

if defined AI_PROFILE (
    echo  %YELLOW%[*] Pulling !AEGIS_MODEL! model for Ollama - first time only...%RESET%
    start "Ollama Pull" /B cmd /c ""%SystemRoot%\System32\timeout.exe" /t 5 /nobreak >nul && docker exec aegis-ollama ollama pull !AEGIS_MODEL! 2>nul"
)

netstat -ano | findstr ":5173 " | findstr "LISTENING" >nul
if !errorlevel! equ 0 (
    echo  %YELLOW%[!] Port 5173 is already in use. Skipping local vite start.%RESET%
) else (
    if /i "%AEGIS_SKIP_FRONTEND_START%"=="1" (
        echo  %YELLOW%[!] AEGIS_SKIP_FRONTEND_START=1. Frontend launch skipped.%RESET%
    ) else (
        if not exist "%ROOT%frontend\node_modules" (
            echo  %YELLOW%[*] node_modules not found. Running npm install...%RESET%
            cd /d "%ROOT%frontend" && call npm install
            if !errorlevel! neq 0 (
                echo  %RED%[!] npm install failed. Dashboard may not work.%RESET%
            )
            cd /d "%ROOT%"
        )
        echo  %PURPLE%[*] Waiting for backend to initialize...%RESET%
        call :sleep 8
        echo  %CYAN%[*] Starting Vite dev dashboard on http://localhost:5173 ^(container UI: http://localhost:3000^)...%RESET%
        start "Aegis Dashboard" cmd /k "cd /d "%ROOT%frontend" && set VITE_API_URL=http://127.0.0.1:8000/api/v1 && npm run dev"
    )
)
echo  %GREEN%[+] Platform is running!%RESET%
echo  %GREEN%[+] Dev API: http://127.0.0.1:8000/api/v1 ^| Dev UI: http://localhost:5173 ^| Container UI: http://localhost:3000%RESET%
echo  %GREEN%[+] Production (TLS): https://aegis.local (requires hosts file entry)%RESET%
call :maybe_pause
goto menu_or_exit

:view_logs
echo.
echo  %PURPLE%[*] Ultimi log del backend...%RESET%
docker compose -p aegis logs --tail=80 aegis-brain
call :maybe_pause
goto menu_or_exit

:pilot
echo.
echo  %PURPLE%=== AEGIS PILOT: platform + agents + verify (single command) ===%RESET%
where python >nul 2>&1
if errorlevel 1 (
    echo  %RED%[!] Python not found on PATH. Install Python 3.15+ to run pilot.%RESET%
    exit /b 1
)
python "%ROOT%scripts\pilot.py" %~2 %~3 %~4 %~5
exit /b %errorlevel%

:stop
echo.
echo  %RED%[*] Stopping Docker services...%RESET%
cd /d "%ROOT%"
call docker compose down
echo  %RED%[*] NOTE: host agents/background npm windows may need manual close or taskkill.%RESET%
call :maybe_pause
goto menu_or_exit

:clean_db
echo.
echo  %RED%[WARNING] This will wipe the Postgres Database volume!%RESET%
if /i "%AEGIS_BATCH%"=="1" (
    echo  %RED%[!] Refusing clean_db in batch mode.%RESET%
    exit /b 2
)
set /p confirm="Are you sure? (y/n): "
if /i "%confirm%"=="y" (
    call docker compose down -v
    echo  %GREEN%[+] Database wiped. It will be recreated on next startup.%RESET%
)
call :maybe_pause
goto menu_or_exit

:sleep
:: Pausa robusta. Da Git Bash/MSYS il "timeout" di PATH e' quello di coreutils,
:: quindi `timeout /t 2` fallisce con "invalid time interval": si usa l'exe
:: assoluto di Windows, che e' immune allo shadowing.
"%SystemRoot%\System32\timeout.exe" /t %~1 /nobreak >nul 2>&1
exit /b 0

:maybe_pause
if /i "%AEGIS_BATCH%"=="1" exit /b 0
pause
exit /b 0

:menu_or_exit
if not "%~1"=="" exit /b 0
goto menu
