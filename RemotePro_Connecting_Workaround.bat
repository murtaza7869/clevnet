@echo off
rem ==========================================================================
rem  Faronics Remote Pro - temporary workaround for sessions that stay at
rem  "Connecting".
rem
rem  Removes one Remote Connect registry entry. Nothing else is changed.
rem  No restart is needed.
rem
rem  Run as administrator. On Deep Freeze computers, run it while Thawed.
rem
rem  Usage:  RemotePro_Connecting_Workaround.bat [/quiet]
rem          /quiet   do not wait for a key press (for remote deployment)
rem
rem  Exit codes:  0 = done, or nothing to remove
rem               1 = not run as administrator
rem               2 = the value could not be deleted
rem               3 = not a 64-bit Windows computer (not affected)
rem ==========================================================================
setlocal
set "KEY=HKLM\SOFTWARE\Classes\CLSID\{E612E7D0-746C-40CA-9478-75F7EEFADED5}"
set "VAL=FRC"
set "RC=0"

echo.
echo Faronics Remote Pro - "Connecting" workaround
echo Computer: %COMPUTERNAME%
echo.

if /i "%PROCESSOR_ARCHITECTURE%"=="x86" if not defined PROCESSOR_ARCHITEW6432 goto :not64

"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 goto :notadmin

reg query "%KEY%" /v %VAL% /reg:64 >nul 2>&1
if errorlevel 1 goto :absent

reg delete "%KEY%" /v %VAL% /f /reg:64 >nul 2>&1
reg query "%KEY%" /v %VAL% /reg:64 >nul 2>&1
if not errorlevel 1 goto :failed

echo SUCCESS: the value was removed.
echo Start Remote Pro again from the Deep Freeze Cloud console.
echo.
echo NOTE: On a Deep Freeze computer this must be done while Thawed,
echo       otherwise the next restart brings the problem back.
goto :end

:absent
echo Nothing to remove: the value is not present on this computer.
goto :end

:notadmin
echo ERROR: administrator rights are required.
echo Right-click this file and choose "Run as administrator".
set "RC=1"
goto :end

:failed
echo ERROR: the value could not be deleted. Please contact Faronics Support.
set "RC=2"
goto :end

:not64
echo This computer runs 32-bit Windows and is not affected. Nothing was changed.
set "RC=3"
goto :end

:end
echo.
if /i not "%~1"=="/quiet" pause
endlocal & exit /b %RC%
