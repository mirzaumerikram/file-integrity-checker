# Demo Script for File Integrity Checker Presentation

## Preparation (Before Demo)

1. **Create Test Folder**
   - Create `C:\Users\mzees\Documents\TestFolder`
   - Add 3-4 sample files:
     - `document.txt` - "This is a confidential document"
     - `important.pdf` - Any PDF file
     - `data.xlsx` - Any Excel file
     - `config.json` - `{"setting": "value"}`

2. **Launch Application**
   ```powershell
   cd C:\Users\mzees\.gemini\antigravity\scratch\file-integrity-checker
   python src/main.py
   ```

3. **Have Notepad Ready**
   - For editing files during demo

---

## Demo Flow (4 minutes total)

### Phase 1: Introduction (30 seconds)

**Say:**
> "Good morning/afternoon. Today I'm presenting my File Integrity Checker - a security tool that monitors folders for unauthorized changes in real-time."

**Show:**
- Clean, modern dark-mode interface
- Point out professional UI elements

**Say:**
> "This is similar to enterprise tools like Tripwire and OSSEC used in production environments."

---

### Phase 2: Setup & Theory (1 minute)

**Action:** Click Browse → Select TestFolder

**Say:**
> "First, I select the folder to monitor. In a real scenario, this could be a critical system directory or database folder."

**Action:** Show algorithm dropdown

**Say:**
> "The system supports three hash algorithms:
> - MD5: Fast but vulnerable to collision attacks (CVE-2004-2761)
> - SHA-256: Industry standard, recommended for production
> - SHA-512: Maximum security
> 
> I'm using SHA-256 because it provides 128-bit security strength with good performance."

**Action:** Click "Create Baseline"

**Say:**
> "Creating a baseline means taking a snapshot of all files with their hash values. This becomes our trusted reference state."

**Show:** Progress indicator → Baseline created (X files)

---

### Phase 3: Live Attack Simulation (1.5 minutes)

**Action:** Click "Start Monitoring"

**Say:**
> "Now the system is actively monitoring. Let me simulate three types of attacks."

#### Attack 1: File Modification
**Action:** 
1. Minimize application
2. Open `document.txt` in Notepad
3. Add text: "HACKED BY ATTACKER"
4. Save and close

**Restore application**

**Show:** Yellow warning in activity feed

**Say:**
> "The system detected the modification instantly. It calculated a new hash and compared it with the baseline. The severity is WARNING because it's a document file."

#### Attack 2: Malware Creation
**Action:**
1. Minimize application
2. Create new file `malware.exe` (just create empty .exe file)

**Restore application**

**Show:** RED CRITICAL alert dialog pops up

**Say:**
> "This triggered a CRITICAL alert because:
> 1. It's an executable file (.exe)
> 2. The threat analyzer flagged it as a potential malware vector
> 3. The system recommends scanning with antivirus
> 
> In a ransomware attack, you'd see hundreds of these alerts as files get encrypted."

**Action:** Click OK on alert

#### Attack 3: File Deletion
**Action:**
1. Minimize application
2. Delete `important.pdf`

**Restore application**

**Show:** Orange alert for deletion

**Say:**
> "File deletion is also detected and logged. This could indicate data theft or sabotage."

---

### Phase 4: Technical Deep Dive (1 minute)

**Action:** Click "View Logs"

**Say:**
> "All events are logged in structured JSON format for forensic analysis. Each log entry includes:
> - Timestamp
> - Event type
> - File path
> - Old and new hash values
> - Threat severity score
> - Recommendations"

**Explain Architecture:**
> "The technical implementation uses:
> 
> **1. Watchdog Library**: For real-time filesystem event monitoring
> - More efficient than polling
> - Detects changes instantly
> 
> **2. Threat Intelligence**:
> - Suspicious file extension detection
> - Rapid change detection (ransomware behavior)
> - Severity scoring algorithm
> 
> **3. Baseline Comparison**:
> - Similar to Tripwire's approach
> - Cryptographic verification of file integrity
> - Version management for multiple baselines"

**Explain Security Theory:**
> "Why SHA-256 over MD5?
> - MD5 has known collision vulnerabilities (CVE-2004-2761)
> - Attackers can create two different files with the same MD5 hash
> - SHA-256 is collision-resistant and NIST-approved
> - In production, you'd use SHA-256 or SHA-512"

---

## Backup Talking Points

If you have extra time or get questions:

### Real-World Applications
- "This type of system is used by:
  - Banks to protect transaction databases
  - Hospitals for HIPAA compliance
  - Government agencies for classified data
  - Any organization needing audit trails"

### Ransomware Detection
- "The rapid change detection is specifically designed for ransomware
  - If 10+ files change in 60 seconds → CRITICAL alert
  - This gives you seconds to disconnect from network
  - Can save thousands of files from encryption"

### Future Enhancements
- "For production deployment, I would add:
  - Database backend for scalability
  - Email/SMS notifications
  - File quarantine system
  - PDF report generation
  - Multi-folder monitoring"

---

## Common Questions & Answers

**Q: How does it detect changes so fast?**
A: "It uses the watchdog library which hooks into the operating system's filesystem events. The OS notifies us immediately when a file changes, rather than us checking repeatedly."

**Q: What if a legitimate program modifies files?**
A: "You can add ignore patterns in the config file. For example, ignore `*.tmp` or `*.log` files. You can also whitelist specific applications."

**Q: Can this prevent attacks?**
A: "This is a detection tool, not prevention. It alerts you immediately so you can respond. In a real deployment, you'd combine this with firewalls, antivirus, and access controls."

**Q: How much overhead does monitoring add?**
A: "Very minimal. The watchdog library is event-driven, not polling. Hash calculation only happens when files change. On my test folder with 100 files, CPU usage is less than 1%."

---

## Closing Statement

**Say:**
> "In summary, this File Integrity Checker demonstrates:
> - Deep understanding of cryptographic hash algorithms
> - Real-time security monitoring
> - Professional software engineering practices
> - Practical application of information security concepts
> 
> Thank you for your attention. I'm happy to answer any questions."

---

## Emergency Backup Plan

If the live demo fails:
1. Have screenshots ready of:
   - Main interface
   - Alert dialog
   - Activity feed with events
   - Log viewer

2. Explain the code:
   - Show `hash_engine.py` - hash calculation
   - Show `file_monitor.py` - watchdog integration
   - Show `threat_analyzer.py` - threat scoring

3. Run unit tests:
   ```powershell
   pytest tests/test_hash_engine.py -v
   ```
   - Shows professional testing practices
