@echo off
setlocal
cd /d "%~dp0"
title Rivet - Private API key setup
echo.
echo RIVET - PRIVATE GROQ KEY SETUP
echo.
echo Your key will stay invisible while you paste it. This is normal.
echo Paste it, press Enter, paste it again, then press Enter again.
echo Never type the key as a command or send it in chat.
echo.
where py >nul 2>nul
if errorlevel 1 (
    python manage_key.py --provider groq
) else (
    py -3 manage_key.py --provider groq
)
if errorlevel 1 (
    echo.
    echo Setup did not finish successfully. Read the message above.
    echo Share only that message if you need help. Never share the key.
)
echo.
pause
endlocal
