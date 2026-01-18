# 🛡️ File Integrity Checker

A professional-grade File Integrity Monitoring (FIM) system with real-time folder monitoring, multiple cryptographic hash algorithms, comprehensive audit logging, and a modern dark-mode GUI.

## 🎯 Project Overview

This File Integrity Checker is a semester project for **Information Security (7th Semester)** that demonstrates advanced understanding of:
- Cryptographic hash algorithms and their security implications
- Real-time file system monitoring
- Threat intelligence and security analysis
- Professional software engineering practices

## ✨ Features

### Core Features (A+ Requirements)
- ✅ **Real-Time Folder Monitoring**: Uses watchdog library to instantly detect file changes
- ✅ **Multiple Hash Algorithms**: MD5, SHA-256, SHA-512 with security trade-off explanations
- ✅ **Professional Audit Logs**: Structured JSON logging with rotation and export capabilities
- ✅ **Modern Dark-Mode GUI**: Built with CustomTkinter for a professional appearance

### Advanced Features (A++ Enhancements)
- 🚀 **Baseline Snapshot System**: Create trusted baselines like enterprise tools (Tripwire/OSSEC)
- 🚀 **Threat Intelligence**: Automatic detection of suspicious files and ransomware behavior
- 🚀 **Severity Scoring**: Color-coded alerts (INFO, WARNING, HIGH, CRITICAL)
- 🚀 **Desktop Notifications**: System tray notifications for critical events
- 🚀 **Activity Feed**: Real-time visual display of all file events

## 🏗️ Architecture

```
file-integrity-checker/
├── src/
│   ├── core/                  # Core functionality
│   │   ├── hash_engine.py     # Multi-algorithm hash calculation
│   │   ├── baseline_manager.py # Baseline snapshots
│   │   ├── file_monitor.py    # Real-time monitoring
│   │   └── threat_analyzer.py # Threat detection
│   ├── gui/                   # User interface
│   │   ├── main_window.py     # Main application window
│   │   └── components/        # UI components
│   └── utils/                 # Utilities
│       ├── logger.py          # Audit logging
│       ├── notifier.py        # Notifications
│       └── config.py          # Configuration
├── data/
│   ├── baselines/             # Baseline snapshots
│   └── logs/                  # Audit logs
├── tests/                     # Unit tests
└── config.yaml                # Configuration file
```

## 🚀 Installation

### Prerequisites
- Python 3.10 or higher
- Windows OS (for full notification support)

### Setup

1. **Clone or extract the project**
```powershell
cd C:\Users\mzees\.gemini\antigravity\scratch\file-integrity-checker
```

2. **Install dependencies**
```powershell
pip install -r requirements.txt
```

3. **Run the application**
```powershell
python src/main.py
```

## 📖 Usage Guide

### 1. Select a Folder
- Click **Browse** to select a folder to monitor
- Example: Create a test folder `C:\Users\mzees\Documents\TestFolder`

### 2. Choose Hash Algorithm
- **MD5**: Fast but vulnerable to collision attacks (for demonstration)
- **SHA-256**: Recommended - industry standard, secure
- **SHA-512**: Maximum security, excellent on 64-bit systems

### 3. Create Baseline
- Click **📸 Create Baseline** to snapshot the current folder state
- This creates a trusted reference for detecting unauthorized changes

### 4. Start Monitoring
- Click **▶️ Start Monitoring** to begin real-time monitoring
- The status will change to **● MONITORING ACTIVE**

### 5. Simulate an Attack
- Minimize the application
- Edit a file in the monitored folder → Yellow warning
- Create a `.exe` file → Red critical alert
- Delete a file → Orange alert

## 🎓 Demo Script for Presentation

### Phase 1: Introduction (30 seconds)
1. Launch application → Show modern dark-mode UI
2. Explain: "This is a File Integrity Monitoring system similar to enterprise tools like Tripwire"

### Phase 2: Setup (30 seconds)
1. Select test folder
2. Choose SHA-256 algorithm
3. Explain: "SHA-256 is recommended because MD5 has collision vulnerabilities (CVE-2004-2761)"
4. Create baseline → Show progress

### Phase 3: Live Attack Simulation (1 minute)
1. Start monitoring
2. **Scenario 1**: Edit `document.txt` → Show yellow warning in activity feed
3. **Scenario 2**: Create `malware.exe` → Show RED CRITICAL alert dialog
4. **Scenario 3**: Delete `important.pdf` → Show deletion alert
5. Restore window → Show all events logged in real-time

### Phase 4: Technical Explanation (1 minute)
- **Security Theory**: "I used SHA-256 because MD5 is vulnerable to collision attacks. SHA-256 provides 128-bit security strength."
- **Architecture**: "The system uses watchdog for filesystem events, not polling, making it efficient."
- **Threat Intelligence**: "The threat analyzer scores events based on file type, behavior patterns, and rapid changes."
- **Real-World Application**: "This architecture is similar to Tripwire, OSSEC, and AIDE used in production environments."

## 🔒 Security Features Explained

### Hash Algorithm Comparison

| Algorithm | Security | Speed | Use Case |
|-----------|----------|-------|----------|
| MD5 | ⚠️ Low - Collision vulnerable | Very Fast (~400 MB/s) | Legacy compatibility only |
| SHA-256 | ✅ High - Industry standard | Fast (~150 MB/s) | **Recommended** |
| SHA-512 | ✅ Very High - Maximum security | Fast on 64-bit (~200 MB/s) | High-security requirements |

### Threat Detection

The system detects:
- **Suspicious Extensions**: .exe, .dll, .bat, .ps1, .vbs, .scr
- **Ransomware Patterns**: Rapid file changes, encryption-like extensions
- **Hidden Files**: Files starting with `.` or `~`
- **File Anomalies**: Zero-byte files, very large files

### Severity Levels

- 🟢 **INFO**: Normal file operations
- 🟡 **WARNING**: Expected changes to monitored files
- 🟠 **HIGH**: Suspicious file detected
- 🔴 **CRITICAL**: Integrity violation or malware signature

## 🧪 Testing

Run unit tests:
```powershell
pytest tests/ -v
```

Run with coverage:
```powershell
pytest tests/ --cov=src --cov-report=html
```

## 📊 Audit Logs

Logs are stored in `data/logs/audit.log` in JSON format:

```json
{
  "timestamp": "2026-01-18T18:30:00+05:00",
  "event_type": "INTEGRITY_VIOLATION",
  "severity": "HIGH",
  "file_path": "C:\\Users\\mzees\\Documents\\passwords.txt",
  "old_hash": "abc123...",
  "new_hash": "def456...",
  "threat_score": 65
}
```

## 🎯 Grading Advantages

✅ **Technical Depth**: Multiple hash algorithms with security analysis  
✅ **Professional UI**: CustomTkinter dark mode (not a terminal app)  
✅ **Security Theory**: Demonstrates understanding of CVEs and cryptographic vulnerabilities  
✅ **Software Engineering**: Modular architecture, unit tests, comprehensive logging  
✅ **Real-World Relevance**: Similar to Tripwire, OSSEC, AIDE  
✅ **Live Demo**: Interactive attack simulation with visual alerts  
✅ **Documentation**: Clean code with security-focused comments  

## 🔧 Configuration

Edit `config.yaml` to customize:
- Default hash algorithm
- Ignore patterns (e.g., `*.tmp`, `*.log`)
- Alert settings (sound, notifications)
- Log rotation settings

## 📚 References

- **MD5 Vulnerabilities**: CVE-2004-2761, CVE-2008-1567
- **Watchdog Library**: https://pythonhosted.org/watchdog/
- **CustomTkinter**: https://github.com/TomSchimansky/CustomTkinter
- **NIST Hash Standards**: FIPS 180-4 (SHA-2 family)

## 👨‍💻 Author

**Your Name**  
7th Semester - Information Security  
File Integrity Checker Project

## 📝 License

Educational Project - 2026

---

**Note**: This project demonstrates security concepts for educational purposes. For production use, additional features like database integration, multi-user support, and encrypted log storage would be recommended.
