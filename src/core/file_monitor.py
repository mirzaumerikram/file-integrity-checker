"""
File Monitor Module
Real-time folder monitoring using watchdog library

This module watches a folder for file system events and detects:
- File creation
- File modification (with hash verification)
- File deletion
- File movement/renaming
"""

import time
from pathlib import Path
from typing import Optional, Callable, Set
from queue import Queue
from threading import Thread, Event
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from core.hash_engine import HashEngine, HashAlgorithm
from core.threat_analyzer import ThreatAnalyzer, ThreatAssessment


class EventType(Enum):
    """File system event types"""
    FILE_CREATED = "FILE_CREATED"
    FILE_MODIFIED = "FILE_MODIFIED"
    FILE_DELETED = "FILE_DELETED"
    FILE_MOVED = "FILE_MOVED"
    INTEGRITY_VIOLATION = "INTEGRITY_VIOLATION"


@dataclass
class FileEvent:
    """Represents a file system event with integrity information"""
    event_type: EventType
    file_path: Path
    timestamp: datetime
    old_hash: Optional[str] = None
    new_hash: Optional[str] = None
    threat_assessment: Optional[ThreatAssessment] = None
    user: Optional[str] = None
    process: Optional[str] = None
    
    def to_dict(self) -> dict:
        """Convert to dictionary for logging"""
        return {
            'timestamp': self.timestamp.isoformat(),
            'event_type': self.event_type.value,
            'file_path': str(self.file_path),
            'old_hash': self.old_hash,
            'new_hash': self.new_hash,
            'severity': self.threat_assessment.severity.value if self.threat_assessment else 'INFO',
            'threat_score': self.threat_assessment.score if self.threat_assessment else 0,
            'threat_reasons': self.threat_assessment.reasons if self.threat_assessment else [],
            'user': self.user,
            'process': self.process
        }


class FileMonitorHandler(FileSystemEventHandler):
    """Handles file system events from watchdog"""
    
    def __init__(
        self, 
        event_queue: Queue,
        hash_engine: HashEngine,
        threat_analyzer: ThreatAnalyzer,
        baseline_hashes: dict,
        ignore_patterns: Set[str]
    ):
        """
        Initialize event handler
        
        Args:
            event_queue: Queue to put events into
            hash_engine: Hash engine for calculating file hashes
            threat_analyzer: Threat analyzer for security assessment
            baseline_hashes: Dictionary of baseline hashes {relative_path: hash}
            ignore_patterns: Set of patterns to ignore
        """
        super().__init__()
        self.event_queue = event_queue
        self.hash_engine = hash_engine
        self.threat_analyzer = threat_analyzer
        self.baseline_hashes = baseline_hashes
        self.ignore_patterns = ignore_patterns
    
    def _should_ignore(self, file_path: Path) -> bool:
        """Check if file should be ignored"""
        for pattern in self.ignore_patterns:
            if file_path.match(pattern):
                return True
        return False
    
    def on_created(self, event: FileSystemEvent):
        """Handle file creation"""
        if event.is_directory:
            return
        
        file_path = Path(event.src_path)
        
        if self._should_ignore(file_path):
            return
        
        try:
            # Calculate hash of new file
            new_hash = self.hash_engine.calculate_hash_quick(file_path)
            
            # Analyze threat
            threat = self.threat_analyzer.analyze_file_event(
                file_path, 
                'created',
                new_hash=new_hash
            )
            
            # Create event
            file_event = FileEvent(
                event_type=EventType.FILE_CREATED,
                file_path=file_path,
                timestamp=datetime.now(),
                new_hash=new_hash,
                threat_assessment=threat
            )
            
            self.event_queue.put(file_event)
            
        except Exception as e:
            print(f"Error processing created file {file_path}: {e}")
    
    def on_modified(self, event: FileSystemEvent):
        """Handle file modification"""
        if event.is_directory:
            return
        
        file_path = Path(event.src_path)
        
        if self._should_ignore(file_path):
            return
        
        try:
            # Calculate new hash
            new_hash = self.hash_engine.calculate_hash_quick(file_path)
            
            # Get baseline hash if exists
            # Note: This is a simplified version - in real implementation,
            # we'd need to track the monitored folder root
            old_hash = self.baseline_hashes.get(file_path.name)
            
            # Determine if this is an integrity violation
            event_type = EventType.FILE_MODIFIED
            if old_hash and old_hash != new_hash:
                event_type = EventType.INTEGRITY_VIOLATION
            
            # Analyze threat
            threat = self.threat_analyzer.analyze_file_event(
                file_path,
                'modified',
                old_hash=old_hash,
                new_hash=new_hash
            )
            
            # Create event
            file_event = FileEvent(
                event_type=event_type,
                file_path=file_path,
                timestamp=datetime.now(),
                old_hash=old_hash,
                new_hash=new_hash,
                threat_assessment=threat
            )
            
            self.event_queue.put(file_event)
            
        except Exception as e:
            print(f"Error processing modified file {file_path}: {e}")
    
    def on_deleted(self, event: FileSystemEvent):
        """Handle file deletion"""
        if event.is_directory:
            return
        
        file_path = Path(event.src_path)
        
        if self._should_ignore(file_path):
            return
        
        try:
            # Analyze threat
            threat = self.threat_analyzer.analyze_file_event(
                file_path,
                'deleted'
            )
            
            # Create event
            file_event = FileEvent(
                event_type=EventType.FILE_DELETED,
                file_path=file_path,
                timestamp=datetime.now(),
                threat_assessment=threat
            )
            
            self.event_queue.put(file_event)
            
        except Exception as e:
            print(f"Error processing deleted file {file_path}: {e}")
    
    def on_moved(self, event: FileSystemEvent):
        """Handle file move/rename"""
        if event.is_directory:
            return
        
        src_path = Path(event.src_path)
        dest_path = Path(event.dest_path)
        
        if self._should_ignore(src_path) or self._should_ignore(dest_path):
            return
        
        try:
            # Analyze threat
            threat = self.threat_analyzer.analyze_file_event(
                dest_path,
                'moved'
            )
            
            # Create event
            file_event = FileEvent(
                event_type=EventType.FILE_MOVED,
                file_path=dest_path,
                timestamp=datetime.now(),
                threat_assessment=threat
            )
            
            self.event_queue.put(file_event)
            
        except Exception as e:
            print(f"Error processing moved file {src_path} -> {dest_path}: {e}")


class FileMonitor:
    """
    Real-time file integrity monitor using watchdog
    """
    
    def __init__(
        self,
        algorithm: HashAlgorithm = HashAlgorithm.SHA256,
        ignore_patterns: Optional[Set[str]] = None
    ):
        """
        Initialize file monitor
        
        Args:
            algorithm: Hash algorithm to use
            ignore_patterns: Set of glob patterns to ignore
        """
        self.hash_engine = HashEngine(algorithm)
        self.threat_analyzer = ThreatAnalyzer()
        self.ignore_patterns = ignore_patterns or set()
        
        self.event_queue = Queue()
        self.observer: Optional[Observer] = None
        self.stop_event = Event()
        self.callback: Optional[Callable] = None
        
        self.monitored_folder: Optional[Path] = None
        self.baseline_hashes: dict = {}
    
    def start_monitoring(
        self,
        folder_path: Path,
        baseline_hashes: Optional[dict] = None,
        event_callback: Optional[Callable[[FileEvent], None]] = None
    ):
        """
        Start monitoring a folder
        
        Args:
            folder_path: Path to folder to monitor
            baseline_hashes: Optional baseline hashes for comparison
            event_callback: Callback function to call for each event
        """
        if not folder_path.exists():
            raise FileNotFoundError(f"Folder not found: {folder_path}")
        
        if not folder_path.is_dir():
            raise ValueError(f"Path is not a directory: {folder_path}")
        
        self.monitored_folder = folder_path
        self.baseline_hashes = baseline_hashes or {}
        self.callback = event_callback
        
        # Create event handler
        event_handler = FileMonitorHandler(
            self.event_queue,
            self.hash_engine,
            self.threat_analyzer,
            self.baseline_hashes,
            self.ignore_patterns
        )
        
        # Create and start observer
        self.observer = Observer()
        self.observer.schedule(event_handler, str(folder_path), recursive=True)
        self.observer.start()
        
        # Start event processing thread
        self.stop_event.clear()
        self.processing_thread = Thread(target=self._process_events, daemon=True)
        self.processing_thread.start()
    
    def stop_monitoring(self):
        """Stop monitoring"""
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)
            self.observer = None
        
        self.stop_event.set()
        
        if hasattr(self, 'processing_thread'):
            self.processing_thread.join(timeout=5)
    
    def is_monitoring(self) -> bool:
        """Check if currently monitoring"""
        return self.observer is not None and self.observer.is_alive()
    
    def _process_events(self):
        """Process events from queue (runs in separate thread)"""
        while not self.stop_event.is_set():
            try:
                # Get event from queue (with timeout to allow checking stop_event)
                if not self.event_queue.empty():
                    event = self.event_queue.get(timeout=0.1)
                    
                    # Call callback if provided
                    if self.callback:
                        self.callback(event)
                else:
                    time.sleep(0.1)
                    
            except Exception as e:
                print(f"Error processing event: {e}")
    
    def get_statistics(self) -> dict:
        """Get monitoring statistics"""
        return {
            'is_monitoring': self.is_monitoring(),
            'monitored_folder': str(self.monitored_folder) if self.monitored_folder else None,
            'algorithm': self.hash_engine.algorithm.name,
            'baseline_files': len(self.baseline_hashes),
            'threat_stats': self.threat_analyzer.get_threat_statistics()
        }
