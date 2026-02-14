# 🛡️ File Integrity Checker - Semester Project

A robust, real-time File Integrity Monitoring (FIM) system designed for our Information Security semester project. This tool helps detect unauthorized modifications, deletions, and additions to critical folders.

## ✨ Key Features
- **Real-Time Monitoring**: Instant detection of file system events (created, modified, deleted).
- **Cryptographic Security**: Supports SHA-256 and SHA-512 hashing for absolute integrity.
- **Self-Integrity (Anti-Tamper)**: Baseline files are signed with HMAC-SHA256 to prevent manual poisoning.
- **Threat Intelligence**: Color-coded alerts based on severity and file types (.exe, .dll, etc.).
- **Professional GUI**: Modern dark-mode interface built with CustomTkinter.
- **Audit Logging**: Comprehensive activity feed and persistent logging for forensic analysis.

## 🚀 Setup Instructions for Team Members

Follow these steps to get the project running on your local machine:

### 1. Prerequisites
- Install [Python 3.10+](https://www.python.org/downloads/)
- Make sure `pip` is added to your system PATH.

### 2. Installation
Open your terminal (PowerShell or CMD) in the project root directory and run:

```powershell
# Install all required libraries
pip install -r requirements.txt
```

### 3. Running the App
```powershell
# Launch the main application
python src/main.py
```

## 📂 Project Structure
- `src/`: Core logic and GUI components.
- `data/`: Where baselines and logs are stored (ignored by git).
- `tests/`: Unit tests for verifying logic.
- `config.yaml`: Application settings and threat rules.

## 🛠️ How to Use
1. **Select Folder**: Click 'Browse' and choose a folder you want to protect.
2. **Create Baseline**: Click 'Create Baseline' to take a secure snapshot of the folder.
3. **Start Monitoring**: Click 'Start Monitoring' to activate real-time protection.
4. **Test it**: Try editing or deleting a file in the protected folder to see the alerts!

## 🧪 Running Tests
If you make changes, verify them by running:
```powershell
pytest tests/
```

---
**Course**: Information Security (7th Semester)  
**Project**: File Integrity Checker  
**Group Submission - 2026**
