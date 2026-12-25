@echo off
setlocal
REM cmd.exe can inherit PS7-specific module paths when invoking Windows PowerShell.
REM Reconstruct the Windows PowerShell defaults in this child only; keep ACL enforcement intact.
set "PSModulePath="
REM drlink.cmd — canonical Data Relay Link Windows CLI identity.
REM DRLINK-PRODUCT-SHIM — ownership marker: uninstall removes only launchers carrying it.
REM PowerShell 5.1 -File rejects a standalone dash before invoking the script.
REM Transport only the three canonical stdin forms as named literal values.
if /I "%~1"=="test" if /I "%~2"=="configuration" if "%~3"=="-" goto stdin_test
if /I "%~1"=="system" if /I "%~2"=="diff" if /I "%~3"=="configuration" if "%~4"=="-" goto stdin_diff
if /I "%~1"=="system" if /I "%~2"=="apply" if /I "%~3"=="configuration" if "%~4"=="-" goto stdin_apply
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0FrpClient.ps1" %*
exit /b %errorlevel%
:stdin_test
if not "%4"=="" goto extra_arguments
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0FrpClient.ps1" test configuration -Id:-
exit /b %errorlevel%
:stdin_diff
if not "%5"=="" goto extra_arguments
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0FrpClient.ps1" system diff configuration -Property:-
exit /b %errorlevel%
:stdin_apply
if /I "%~5"=="--yes" if "%6"=="" goto stdin_apply_yes
if not "%5"=="" goto extra_arguments
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0FrpClient.ps1" system apply configuration -Property:-
exit /b %errorlevel%
:stdin_apply_yes
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0FrpClient.ps1" system apply configuration -Property:- -Yes
exit /b %errorlevel%
:extra_arguments
echo ERROR: unexpected extra arguments.
exit /b 2
