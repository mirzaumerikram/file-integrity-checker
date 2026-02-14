"""
Threat Analyzer Module
Analyzes file changes for suspicious patterns and security threats

This module implements threat intelligence to identify potentially malicious activity:
- Suspicious file extensions (executables, scripts)
- Rapid file changes (ransomware behavior)
- Hidden file creation
- File size anomalies
"""

from pathlib import Path
from typing import Dict, List, Optional
from enum import Enum
from dataclasses import dataclass
from datetime import datetime, timedelta
from collections import deque


class ThreatSeverity(Enum):
    """Threat severity levels"""
    INFO = "INFO"
    WARNING = "WARNING"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    
    def get_color(self) -> str:
        """Get color code for severity"""
        return {
            ThreatSeverity.INFO: "#4CAF50",      # Green
            ThreatSeverity.WARNING: "#FFC107",   # Yellow
            ThreatSeverity.HIGH: "#FF9800",      # Orange
            ThreatSeverity.CRITICAL: "#F44336"   # Red
        }[self]


@dataclass
class ThreatAssessment:
    """Result of threat analysis"""
    severity: ThreatSeverity
    reasons: List[str]
    score: int  # 0-100
    recommendations: List[str]
    
    def get_summary(self) -> str:
        """Get human-readable summary"""
        return f"{self.severity.value}: {', '.join(self.reasons)}"


class ThreatAnalyzer:
    """
    Analyzes file events for security threats
    """
    
    # Suspicious file extensions (common malware vectors)
    SUSPICIOUS_EXTENSIONS = {
        '.exe': 'Executable file',
        '.dll': 'Dynamic Link Library',
        '.bat': 'Batch script',
        '.cmd': 'Command script',
        '.ps1': 'PowerShell script',
        '.vbs': 'VBScript file',
        '.scr': 'Screen saver (often malware)',
        '.com': 'Command file',
        '.pif': 'Program Information File',
        '.msi': 'Windows Installer',
        '.jar': 'Java Archive',
        '.js': 'JavaScript file',
        '.wsf': 'Windows Script File',
        '.hta': 'HTML Application',
        '.reg': 'Registry file'
    }
    
    # Ransomware-like extensions
    RANSOMWARE_EXTENSIONS = {
        '.encrypted', '.locked', '.crypto', '.crypt', '.cerber',
        '.locky', '.zepto', '.odin', '.thor', '.aesir'
    }
    
    # Document extensions (often targeted by ransomware)
    DOCUMENT_EXTENSIONS = {
        '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
        '.pdf', '.txt', '.rtf', '.odt', '.ods', '.odp'
    }
    
    def __init__(self, rapid_change_threshold: int = 10, time_window_seconds: int = 60):
        """
        Initialize threat analyzer
        
        Args:
            rapid_change_threshold: Number of changes to trigger rapid change alert
            time_window_seconds: Time window for rapid change detection
        """
        # Load config if available
        try:
            from utils.config import config
            self.rapid_change_threshold = config.get('threat_detection.rapid_change_threshold', rapid_change_threshold)
            
            # Update suspicious extensions from config
            config_extensions = config.get('threat_detection.suspicious_extensions', [])
            if config_extensions:
                # Merge with existing or override? Let's merge for safety.
                for ext in config_extensions:
                    if ext not in self.SUSPICIOUS_EXTENSIONS:
                        self.SUSPICIOUS_EXTENSIONS[ext] = "Suspicious file (Configured)"
        except ImportError:
            self.rapid_change_threshold = rapid_change_threshold

        self.time_window_seconds = time_window_seconds
        
        # Track recent events for rapid change detection
        self.recent_events: deque = deque(maxlen=100)
    
    def analyze_file_event(
        self, 
        file_path: Path, 
        event_type: str,
        old_hash: Optional[str] = None,
        new_hash: Optional[str] = None
    ) -> ThreatAssessment:
        """
        Analyze a file event for threats
        
        Args:
            file_path: Path to the file
            event_type: Type of event (created, modified, deleted, moved)
            old_hash: Previous hash (for modifications)
            new_hash: New hash (for modifications)
            
        Returns:
            ThreatAssessment with severity and details
        """
        reasons = []
        score = 0
        recommendations = []
        
        # Track event for rapid change detection
        self.recent_events.append({
            'timestamp': datetime.now(),
            'file': str(file_path),
            'event': event_type
        })
        
        # Check file extension
        extension = file_path.suffix.lower()
        
        # Critical: Suspicious executable extensions
        if extension in self.SUSPICIOUS_EXTENSIONS:
            reasons.append(f"Suspicious file type: {self.SUSPICIOUS_EXTENSIONS[extension]}")
            score += 50  # Increased from 40 to ensure CRITICAL severity
            recommendations.append("Scan file with antivirus before opening")
            recommendations.append("Verify file source and legitimacy")
        
        # Critical: Ransomware-like extensions
        if extension in self.RANSOMWARE_EXTENSIONS:
            reasons.append(f"Ransomware-like extension detected: {extension}")
            score += 50
            recommendations.append("URGENT: Possible ransomware activity")
            recommendations.append("Disconnect from network immediately")
            recommendations.append("Do not pay ransom - contact IT security")
        
        # Check for hidden files (Windows and Unix)
        if file_path.name.startswith('.') or file_path.name.startswith('~'):
            reasons.append("Hidden file detected")
            score += 10
            recommendations.append("Verify if hidden file is legitimate")
        
        # Check for file size anomalies
        if file_path.exists():
            try:
                file_size = file_path.stat().st_size
                
                # Zero-byte files (potential corruption or placeholder)
                if file_size == 0:
                    reasons.append("Zero-byte file detected")
                    score += 15
                    recommendations.append("File may be corrupted or incomplete")
                
                # Very large files (>100MB) being created
                if event_type == 'created' and file_size > 100 * 1024 * 1024:
                    reasons.append(f"Large file created ({file_size / (1024*1024):.1f} MB)")
                    score += 10
                    
            except Exception:
                pass
        
        # Check for deletions
        if event_type == 'deleted':
            reasons.append("File deleted - potential integrity loss")
            score += 20  # Minimum WARNING severity
            recommendations.append("Verify if deletion was authorized")
            recommendations.append("Restore file from backup if necessary")
        
        # Check for rapid changes (ransomware behavior)
        rapid_change_count = self._count_recent_changes()
        if rapid_change_count >= self.rapid_change_threshold:
            reasons.append(f"Rapid file changes detected ({rapid_change_count} files in {self.time_window_seconds}s)")
            score += 35
            recommendations.append("ALERT: Possible ransomware encryption in progress")
            recommendations.append("Immediately disconnect from network")
        
        # Check if document file was modified (ransomware target)
        if event_type == 'modified' and extension in self.DOCUMENT_EXTENSIONS:
            reasons.append("Document file modified")
            score += 5
        
        # Check for complete hash change (file replaced, not edited)
        if old_hash and new_hash and old_hash != new_hash:
            # If hashes are completely different, file was likely replaced
            reasons.append("File content completely changed (possible replacement)")
            score += 20
            recommendations.append("Verify file integrity and source")
        
        # Determine severity based on score
        if score >= 50:  # Lowered from 70 to catch suspicious executables
            severity = ThreatSeverity.CRITICAL
        elif score >= 30:  # Lowered from 40
            severity = ThreatSeverity.HIGH
        elif score >= 15:  # Lowered from 20
            severity = ThreatSeverity.WARNING
        else:
            severity = ThreatSeverity.INFO
            if not reasons:
                reasons.append("Normal file operation")
        
        # Add default recommendations if none exist
        if not recommendations:
            recommendations.append("No action required")
        
        return ThreatAssessment(
            severity=severity,
            reasons=reasons,
            score=min(score, 100),
            recommendations=recommendations
        )
    
    def _count_recent_changes(self) -> int:
        """Count number of changes in recent time window"""
        cutoff_time = datetime.now() - timedelta(seconds=self.time_window_seconds)
        
        count = 0
        for event in self.recent_events:
            if event['timestamp'] >= cutoff_time:
                count += 1
        
        return count
    
    def get_threat_statistics(self) -> Dict:
        """Get statistics about recent threats"""
        if not self.recent_events:
            return {
                'total_events': 0,
                'recent_events': 0,
                'events_per_minute': 0
            }
        
        total_events = len(self.recent_events)
        recent_events = self._count_recent_changes()
        
        # Calculate events per minute
        if self.recent_events:
            time_span = (datetime.now() - self.recent_events[0]['timestamp']).total_seconds()
            events_per_minute = (total_events / time_span) * 60 if time_span > 0 else 0
        else:
            events_per_minute = 0
        
        return {
            'total_events': total_events,
            'recent_events': recent_events,
            'events_per_minute': round(events_per_minute, 2)
        }
    
    def clear_history(self):
        """Clear event history"""
        self.recent_events.clear()
