# NetSentinel AI: Windows 10/11 and VS Code Setup

All commands are for PowerShell. Replace `C:\path\to\NetSentinel-AI` with the folder where you extracted the ZIP.

## 1. Install Python 3.11 or newer

```powershell
winget install Python.Python.3.11
```
Close PowerShell, open it again and check:
```powershell
python --version
```
(You can also install from https://www.python.org/downloads/ and tick "Add python.exe to PATH".)

## 2. Open the project in VS Code

```powershell
cd C:\path\to\NetSentinel-AI
code .
```
Install the VS Code "Python" extension if prompted. Open a terminal in VS Code with Ctrl+` .

## 3. Create and activate a virtual environment

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```
If PowerShell says scripts are disabled:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```
Then activate again. Your prompt should start with `(venv)`. In VS Code press Ctrl+Shift+P, choose "Python: Select Interpreter" and pick the one inside `venv`.

## 4. Install dependencies (includes Scapy)

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## 5. Install Npcap (needed for real packet capture)

1. Download the installer from https://npcap.com and run it.
2. Keep "Install Npcap in WinPcap API-compatible Mode" ticked.
3. Reboot if the installer asks.

Check that Scapy can see your network adapters:
```powershell
python -c "from scapy.all import get_if_list; print(get_if_list())"
```
Demo mode and dataset analysis work without Npcap.

## 6. Run the tests

```powershell
python -m pytest tests -q
```
Expected: all tests pass; one test is skipped if Scapy is not installed.

## 7. Start the application

```powershell
python app.py
```
Open http://127.0.0.1:5000 in your browser. Stop with Ctrl+C. The browser needs internet access to load Chart.js and Socket.IO from the jsDelivr CDN.

## 8. Run demo mode (no administrator rights needed)

Live Monitoring -> Mode: Demo simulation -> Start. A purple banner shows that all data is simulated. Alerts appear within about a minute.

## 9. Train a model and upload datasets

ML Models page:
- Click "Create synthetic demo dataset" for a quick demo (clearly labelled SYNTHETIC), or "Upload CSV", or copy CICIDS2017 / NSL-KDD CSV files into the `datasets` folder and refresh.
- Choose the label column, algorithms and options, then Start training.
- Tick "Use live flow features only" if the model should be usable on live traffic.
- Open the Model Performance tab to compare models and, if compatible, click "Use for live traffic".

## 10. Start real packet monitoring

Live capture needs administrator rights on Windows.
1. Close VS Code and PowerShell. Right-click PowerShell (or VS Code) and choose "Run as administrator".
2. Go to the project folder, activate the environment, and run `python app.py`.
3. Live Monitoring -> Mode: Live capture -> choose the adapter -> Start.

Only authorised networks should be monitored. If capture cannot start the page shows the reason (missing Npcap, missing permission or unknown adapter) and the other modes keep working.

## Troubleshooting

| Problem | Fix |
|---|---|
| `python` not found | Reopen PowerShell after installing Python; check PATH |
| Activation blocked | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| "Scapy is not available" | `pip install scapy` inside the activated environment |
| No interfaces listed | Install Npcap and run as administrator |
| Port 5000 in use | `$env:NETSENTINEL_PORT = "5050"; python app.py` |
| Charts empty | Check internet access to cdn.jsdelivr.net |
