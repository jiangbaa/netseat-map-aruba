@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo [打包工具] 正在將本機巡檢工具打包為免安裝單一 Windows 執行檔 ServiceChecker.exe ...
echo （需於有網路或已安裝 pyinstaller 之開發機執行一次，打包完成後可複製至任何斷網電腦直接執行）
echo.

py -3 -m PyInstaller --onefile --name ServiceChecker --add-data "checker/dashboard.html;checker" service_checker.py
if errorlevel 1 (
    echo [失敗] 請確認已安裝 PyInstaller：pip install pyinstaller
    pause
    exit /b 1
)
echo.
echo [完成] 單一執行檔已產生於：dist\ServiceChecker.exe
echo 使用方式：將 dist\ServiceChecker.exe 與 targets.json 放於同一資料夾，執行：
echo   ServiceChecker.exe --web --open
pause
