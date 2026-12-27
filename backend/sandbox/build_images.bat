@echo off
cd /d "%~dp0"
echo Building VerifyFix sandbox images (Python + JavaScript)...

docker build -f py.Dockerfile -t verifyfix-sandbox-py:latest .
if %ERRORLEVEL% NEQ 0 goto :error

docker build -f js.Dockerfile -t verifyfix-sandbox-js:latest .
if %ERRORLEVEL% NEQ 0 goto :error

echo.
echo [SUCCESS] Built verifyfix-sandbox-py:latest and verifyfix-sandbox-js:latest!
goto :end

:error
echo.
echo [ERROR] Docker build failed. Please ensure Docker Desktop is running.
:end
pause
