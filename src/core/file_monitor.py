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
from typing import Optional, Callable, Set, Any
from queue import Queue, Empty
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
    """
    Lightweight handler for file system events from watchdog.
    Just queues the raw event for processing.
    """
    
    def __init__(self, event_queue: Queue, ignore_patterns: Set[str]):
        """
        Initialize event handler
        
        Args:
            event_queue: Queue to put raw events into
            ignore_patterns: Set of patterns to ignore
        """
        super().__init__()
        self.event_queue = event_queue
        self.ignore_patterns = ignore_patterns
    
    def _should_ignore(self, file_path: Path) -> bool:
        """Check if file should be ignored"""
        for pattern in self.ignore_patterns:
            if file_path.match(pattern):
                return True
        return False
    
    def on_created(self, event: FileSystemEvent):
        if not event.is_directory and not self._should_ignore(Path(event.src_path)):
            self.event_queue.put(('created', event))
            
    def on_modified(self, event: FileSystemEvent):
        if not event.is_directory and not self._should_ignore(Path(event.src_path)):
            self.event_queue.put(('modified', event))
            
    def on_deleted(self, event: FileSystemEvent):
        if not event.is_directory and not self._should_ignore(Path(event.src_path)):
            self.event_queue.put(('deleted', event))
            
    def on_moved(self, event: FileSystemEvent):
        if not event.is_directory:
            src = Path(event.src_path)
            dest = Path(event.dest_path)
            if not self._should_ignore(src) and not self._should_ignore(dest):
                self.event_queue.put(('moved', event))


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
        
        # internal queue holds raw events: (type_str, watchdog_event)
        self.raw_event_queue: Queue = Queue()
        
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
        
        self.monitored_folder = folder_path.resolve()
        self.baseline_hashes = baseline_hashes or {}
        self.callback = event_callback
        
        # Create lightweight event handler
        event_handler = FileMonitorHandler(
            self.raw_event_queue,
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
        """Process raw events from queue (runs in separate thread)"""
        while not self.stop_event.is_set():
            try:
                # Get raw event from queue
                try:
                    event_type_str, raw_event = self.raw_event_queue.get(timeout=0.1)
                except Empty:
                    continue
                
                # Process the event
                self._handle_event(event_type_str, raw_event)
                
            except Exception as e:
                print(f"Error in processing loop: {e}")

    def _handle_event(self, event_type_str: str, raw_event: FileSystemEvent):
        """Handle a single raw event with full analysis"""
        try:
            timestamp = datetime.now()
            
            if event_type_str == 'moved':
                file_path = Path(raw_event.dest_path)
            else:
                file_path = Path(raw_event.src_path)

            # Analyze based on type
            file_event: Optional[FileEvent] = None
            
            if event_type_str == 'created':
                new_hash = self.hash_engine.calculate_hash_quick(file_path)
                threat = self.threat_analyzer.analyze_file_event(
                    file_path, 'created', new_hash=new_hash
                )
                file_event = FileEvent(
                    EventType.FILE_CREATED, file_path, timestamp,
                    new_hash=new_hash, threat_assessment=threat
                )

            elif event_type_str == 'modified':
                new_hash = self.hash_engine.calculate_hash_quick(file_path)
                


                # Correctly resolve relative path for baseline lookup
                try:
                    relative_path = str(file_path.absolute().relative_to(self.monitored_folder))
                except ValueError:
                    # Should not happen if monitoring is correct, but fallback safely
                    relative_path = file_path.name

                old_hash = self.baseline_hashes.get(relative_path)
                
                final_type = EventType.FILE_MODIFIED
                if old_hash and old_hash != new_hash:
                    final_type = EventType.INTEGRITY_VIOLATION
                
                threat = self.threat_analyzer.analyze_file_event(
                    file_path, 'modified', old_hash=old_hash, new_hash=new_hash
                )
                file_event = FileEvent(
                    final_type, file_path, timestamp,
                    old_hash=old_hash, new_hash=new_hash, threat_assessment=threat
                )

            elif event_type_str == 'deleted':
                # Try to resolve relative path to check if it was a baselined file
                old_hash = None
                try:
                    abs_path = file_path.absolute()
                    relative_path = str(abs_path.relative_to(self.monitored_folder))
                    old_hash = self.baseline_hashes.get(relative_path)
                except ValueError:
                    pass

                threat = self.threat_analyzer.analyze_file_event(
                    file_path, 'deleted', old_hash=old_hash
                )
                file_event = FileEvent(
                    EventType.FILE_DELETED, file_path, timestamp,
                    old_hash=old_hash, threat_assessment=threat
                )

            elif event_type_str == 'moved':
                threat = self.threat_analyzer.analyze_file_event(file_path, 'moved')
                file_event = FileEvent(
                    EventType.FILE_MOVED, file_path, timestamp,
                    threat_assessment=threat
                )

            # Dispatch if event was created
            if file_event and self.callback:
                self.callback(file_event)

        except Exception as e:
            print(f"Error handling event {event_type_str} for {raw_event.src_path}: {e}")

    def get_statistics(self) -> dict:
        """Get monitoring statistics"""
        return {
            'is_monitoring': self.is_monitoring(),
            'monitored_folder': str(self.monitored_folder) if self.monitored_folder else None,
            'algorithm': self.hash_engine.algorithm.name,
            'baseline_files': len(self.baseline_hashes),
            'threat_stats': self.threat_analyzer.get_threat_statistics()
        }
