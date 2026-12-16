@echo off
chcp 65001 >nul
cd /d "%~dp0"
title 多設備 Ping 與企業服務巡檢（本機離線 Web 儀表板）

echo ====================================================================
echo   多設備 Ping 與企業服務健康巡檢 — 本機離線模式 (127.0.0.1:8088)
echo   即使外部網路中斷或網卡拔線，本工具仍可於本機正常啟動與排查異常
echo ====================================================================
echo.

set "PYCMD="
where py >nul 2>nul && (py -3 --version >nul 2>nul && set "PYCMD=py -3")
if not defined PYCMD (
    where python >nul 2>nul && set "PYCMD=python"
)
if not defined PYCMD (
    echo [錯誤] 找不到 Python 3。請先安裝 Python 3.9+ 或使用已打包的 ServiceChecker.exe。
    pause
    exit /b 1
)

if exist "targets.json" (
    set "CFG_ARG=-c targets.json"
) else if exist "targets.csv" (
    set "CFG_ARG=-c targets.csv"
) else (
    echo [提示] 尚未建立 targets.json，將使用 targets.example.json（可於網頁內直接新增/修改設備）
    set "CFG_ARG=-c targets.example.json"
)

%PYCMD% service_checker.py %CFG_ARG% --web --host 127.0.0.1 --port 8088 --open %*
pause
