@echo off
rem Double-click to open the mini-autopsy desktop app.
rem Requires Python with the packages in requirements.txt installed.
cd /d "%~dp0"
where pythonw >nul 2>nul && ( start "" pythonw -m mini_autopsy gui & goto :eof )
where py      >nul 2>nul && ( start "" py -3 -m mini_autopsy gui & goto :eof )
start "" python -m mini_autopsy gui
