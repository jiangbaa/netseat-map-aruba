@echo off
chcp 65001 >nul
cd /d "%~dp0"
title 多設備 Ping 與企業服務即時巡檢（本機 CLI）

echo ====================================================================
echo   多設備 Ping 與企業服務健康巡檢 — 本機快速掃描與離線留存報告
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
    set "CFG_ARG=-c targets.example.json"
)

%PYCMD% service_checker.py %CFG_ARG% --save-dir reports --open %*
echo.
echo [完成] 離線 HTML / CSV / JSON 報告已保存於 reports\ 資料夾。
pause
