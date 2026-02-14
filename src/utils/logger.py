"""
Audit Logger Module
Structured JSON logging system for file integrity events

Provides professional-grade audit trail with:
- Structured JSON format for easy parsing
- Log rotation to prevent disk space issues
- Filtering and search capabilities
- Export to CSV/JSON
"""

import json
import logging
from pathlib import Path
from typing import List, Optional, Dict
from datetime import datetime
from logging.handlers import RotatingFileHandler
from dataclasses import asdict


class AuditLogger:
    """
    Structured audit logger for file integrity events
    """
    
    def __init__(
        self,
        log_directory: Path,
        max_file_size_mb: int = 10,
        backup_count: int = 5
    ):
        """
        Initialize audit logger
        
        Args:
            log_directory: Directory to store log files
            max_file_size_mb: Maximum size of each log file in MB
            backup_count: Number of backup log files to keep
        """
        self.log_directory = Path(log_directory)
        self.log_directory.mkdir(parents=True, exist_ok=True)
        
        # Create log file path
        self.log_file = self.log_directory / "audit.log"
        
        # Set up rotating file handler
        max_bytes = max_file_size_mb * 1024 * 1024
        self.file_handler = RotatingFileHandler(
            self.log_file,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding='utf-8'
        )
        
        # Set up logger
        self.logger = logging.getLogger('FileIntegrityAudit')
        self.logger.setLevel(logging.INFO)
        self.logger.addHandler(self.file_handler)
        
        # Prevent duplicate logs
        self.logger.propagate = False
    
    def log_event(self, event_data: dict):
        """
        Log a file integrity event
        
        Args:
            event_data: Dictionary containing event information
        """
        # Add timestamp if not present
        if 'timestamp' not in event_data:
            event_data['timestamp'] = datetime.now().isoformat()
        
        # Convert to JSON string
        log_entry = json.dumps(self._mask_sensitive_data(event_data), ensure_ascii=False)
        
        # Log to file
        self.logger.info(log_entry)
        
    def _mask_sensitive_data(self, data: dict) -> dict:
        """Mask sensitive keys in log data"""
        sensitive_keys = {'password', 'secret', 'key', 'token', 'auth'}
        masked_data = data.copy()
        
        for key, value in data.items():
            if key.lower() in sensitive_keys:
                masked_data[key] = "***MASKED***"
            elif isinstance(value, dict):
                masked_data[key] = self._mask_sensitive_data(value)
                
        return masked_data
    
    def log_file_event(self, file_event):
        """
        Log a FileEvent object
        
        Args:
            file_event: FileEvent object from file_monitor
        """
        event_dict = file_event.to_dict()
        self.log_event(event_dict)
    
    def log_baseline_created(
        self,
        folder_path: Path,
        algorithm: str,
        file_count: int,
        baseline_file: Path
    ):
        """Log baseline creation event"""
        self.log_event({
            'event_type': 'BASELINE_CREATED',
            'folder_path': str(folder_path),
            'algorithm': algorithm,
            'file_count': file_count,
            'baseline_file': str(baseline_file),
            'severity': 'INFO'
        })
    
    def log_monitoring_started(self, folder_path: Path, algorithm: str):
        """Log monitoring start event"""
        self.log_event({
            'event_type': 'MONITORING_STARTED',
            'folder_path': str(folder_path),
            'algorithm': algorithm,
            'severity': 'INFO'
        })
    
    def log_monitoring_stopped(self, folder_path: Path):
        """Log monitoring stop event"""
        self.log_event({
            'event_type': 'MONITORING_STOPPED',
            'folder_path': str(folder_path),
            'severity': 'INFO'
        })
    
    def log_error(self, error_message: str, context: Optional[dict] = None):
        """Log an error event"""
        event_data = {
            'event_type': 'ERROR',
            'error_message': error_message,
            'severity': 'CRITICAL'
        }
        
        if context:
            event_data.update(context)
        
        self.log_event(event_data)
    
    def read_logs(
        self,
        max_entries: int = 100,
        severity_filter: Optional[str] = None,
        event_type_filter: Optional[str] = None
    ) -> List[dict]:
        """
        Read log entries from file
        
        Args:
            max_entries: Maximum number of entries to return
            severity_filter: Filter by severity (INFO, WARNING, HIGH, CRITICAL)
            event_type_filter: Filter by event type
            
        Returns:
            List of log entry dictionaries
        """
        if not self.log_file.exists():
            return []
        
        entries = []
        
        try:
            with open(self.log_file, 'r', encoding='utf-8') as f:
                # Read all lines
                lines = f.readlines()
                
                # Process in reverse order (newest first)
                for line in reversed(lines):
                    if len(entries) >= max_entries:
                        break
                    
                    try:
                        entry = json.loads(line.strip())
                        
                        # Apply filters
                        if severity_filter and entry.get('severity') != severity_filter:
                            continue
                        
                        if event_type_filter and entry.get('event_type') != event_type_filter:
                            continue
                        
                        entries.append(entry)
                        
                    except json.JSONDecodeError:
                        continue
        
        except Exception as e:
            print(f"Error reading logs: {e}")
        
        return entries
    
    def export_to_json(self, output_file: Path, max_entries: Optional[int] = None):
        """
        Export logs to JSON file
        
        Args:
            output_file: Path to output file
            max_entries: Maximum number of entries to export (None = all)
        """
        entries = self.read_logs(max_entries=max_entries or 10000)
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(entries, f, indent=2, ensure_ascii=False)
    
    def export_to_csv(self, output_file: Path, max_entries: Optional[int] = None):
        """
        Export logs to CSV file
        
        Args:
            output_file: Path to output file
            max_entries: Maximum number of entries to export (None = all)
        """
        import csv
        
        entries = self.read_logs(max_entries=max_entries or 10000)
        
        if not entries:
            return
        
        # Get all unique keys from entries
        all_keys = set()
        for entry in entries:
            all_keys.update(entry.keys())
        
        fieldnames = sorted(all_keys)
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(entries)
    
    def get_statistics(self) -> dict:
        """Get statistics about logged events"""
        entries = self.read_logs(max_entries=10000)
        
        if not entries:
            return {
                'total_events': 0,
                'by_severity': {},
                'by_event_type': {}
            }
        
        # Count by severity
        by_severity = {}
        by_event_type = {}
        
        for entry in entries:
            severity = entry.get('severity', 'UNKNOWN')
            event_type = entry.get('event_type', 'UNKNOWN')
            
            by_severity[severity] = by_severity.get(severity, 0) + 1
            by_event_type[event_type] = by_event_type.get(event_type, 0) + 1
        
        return {
            'total_events': len(entries),
            'by_severity': by_severity,
            'by_event_type': by_event_type
        }
    
    def clear_logs(self):
        """Clear all log files"""
        if self.log_file.exists():
            self.log_file.unlink()
        
        # Remove backup files
        for backup_file in self.log_directory.glob("audit.log.*"):
            backup_file.unlink()
