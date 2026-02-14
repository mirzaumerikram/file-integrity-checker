"""
Main Window
Primary GUI for File Integrity Checker
"""

import customtkinter as ctk
from pathlib import Path
from tkinter import filedialog
from typing import Optional
import threading

from core.hash_engine import HashEngine, HashAlgorithm
from core.baseline_manager import BaselineManager
from core.file_monitor import FileMonitor, EventType
from core.threat_analyzer import ThreatSeverity
from utils.logger import AuditLogger
from utils.notifier import Notifier
from utils.config import config
from gui.components.activity_feed import ActivityFeed
from gui.components.alert_dialog import AlertDialog


class MainWindow(ctk.CTk):
    """Main application window"""
    
    def __init__(self):
        super().__init__()
        
        # Configure window
        self.title("🛡️ File Integrity Checker")
        self.geometry("900x700")
        
        # Set theme
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        
        # Initialize components
        self.baseline_manager = BaselineManager(
            Path("data/baselines"),
            ignore_patterns=config.get('monitoring.ignore_patterns', [])
        )
        
        self.audit_logger = AuditLogger(
            Path("data/logs"),
            max_file_size_mb=config.get('logging.max_file_size_mb', 10)
        )
        
        self.notifier = Notifier(
            enable_sound=config.get('alerts.enable_sound', True),
            enable_notifications=config.get('alerts.enable_notifications', True)
        )
        
        self.file_monitor: Optional[FileMonitor] = None
        self.monitored_folder: Optional[Path] = None
        self.current_algorithm = HashAlgorithm.SHA256
        self.baseline_hashes: dict = {}
        
        # Create UI
        self._create_ui()
        
        # Protocol for window close
        self.protocol("WM_DELETE_WINDOW", self._on_closing)
    
    def _create_ui(self):
        """Create the user interface"""
        
        # Configure grid
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)
        
        # Header
        header_frame = ctk.CTkFrame(self, fg_color="transparent")
        header_frame.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 10))
        header_frame.grid_columnconfigure(0, weight=1)
        
        title_label = ctk.CTkLabel(
            header_frame,
            text="🛡️ File Integrity Checker",
            font=("Arial", 24, "bold")
        )
        title_label.grid(row=0, column=0, sticky="w")
        
        # Folder selection
        folder_frame = ctk.CTkFrame(self)
        folder_frame.grid(row=1, column=0, sticky="ew", padx=20, pady=10)
        folder_frame.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(
            folder_frame,
            text="📁 Monitored Folder:",
            font=("Arial", 12, "bold")
        ).grid(row=0, column=0, padx=10, pady=10, sticky="w")
        
        self.folder_entry = ctk.CTkEntry(
            folder_frame,
            placeholder_text="Select a folder to monitor...",
            height=35
        )
        self.folder_entry.grid(row=0, column=1, padx=10, pady=10, sticky="ew")
        
        self.browse_button = ctk.CTkButton(
            folder_frame,
            text="Browse",
            command=self._browse_folder,
            width=100,
            height=35
        )
        self.browse_button.grid(row=0, column=2, padx=10, pady=10)
        
        # Settings frame
        settings_frame = ctk.CTkFrame(self)
        settings_frame.grid(row=2, column=0, sticky="ew", padx=20, pady=10)
        settings_frame.grid_columnconfigure(1, weight=1)
        
        # Algorithm selection
        ctk.CTkLabel(
            settings_frame,
            text="🔐 Hash Algorithm:",
            font=("Arial", 12, "bold")
        ).grid(row=0, column=0, padx=10, pady=10, sticky="w")
        
        self.algorithm_var = ctk.StringVar(value="SHA-256")
        self.algorithm_menu = ctk.CTkOptionMenu(
            settings_frame,
            variable=self.algorithm_var,
            values=["MD5 (Fast, Less Secure)", "SHA-256 (Recommended)", "SHA-512 (Maximum Security)"],
            command=self._on_algorithm_changed,
            height=35,
            width=250
        )
        self.algorithm_menu.grid(row=0, column=1, padx=10, pady=10, sticky="w")
        
        # Status
        ctk.CTkLabel(
            settings_frame,
            text="⚡ Status:",
            font=("Arial", 12, "bold")
        ).grid(row=0, column=2, padx=(30, 10), pady=10, sticky="w")
        
        self.status_label = ctk.CTkLabel(
            settings_frame,
            text="● IDLE",
            font=("Arial", 12),
            text_color="gray"
        )
        self.status_label.grid(row=0, column=3, padx=10, pady=10, sticky="w")
        
        # Activity feed
        feed_frame = ctk.CTkFrame(self)
        feed_frame.grid(row=3, column=0, sticky="nsew", padx=20, pady=10)
        feed_frame.grid_columnconfigure(0, weight=1)
        feed_frame.grid_rowconfigure(1, weight=1)
        
        ctk.CTkLabel(
            feed_frame,
            text="📊 REAL-TIME ACTIVITY FEED",
            font=("Arial", 14, "bold")
        ).grid(row=0, column=0, padx=15, pady=(15, 5), sticky="w")
        
        self.activity_feed = ActivityFeed(
            feed_frame,
            fg_color=("gray95", "gray15"),
            corner_radius=10
        )
        self.activity_feed.grid(row=1, column=0, sticky="nsew", padx=15, pady=(5, 15))
        
        # Control buttons
        button_frame = ctk.CTkFrame(self, fg_color="transparent")
        button_frame.grid(row=4, column=0, sticky="ew", padx=20, pady=(10, 20))
        
        self.baseline_button = ctk.CTkButton(
            button_frame,
            text="📸 Create Baseline",
            command=self._create_baseline,
            width=150,
            height=40,
            font=("Arial", 12, "bold")
        )
        self.baseline_button.pack(side="left", padx=5)
        
        self.monitor_button = ctk.CTkButton(
            button_frame,
            text="▶️ Start Monitoring",
            command=self._toggle_monitoring,
            width=150,
            height=40,
            font=("Arial", 12, "bold"),
            fg_color="green",
            hover_color="darkgreen"
        )
        self.monitor_button.pack(side="left", padx=5)
        
        self.logs_button = ctk.CTkButton(
            button_frame,
            text="🔍 View Logs",
            command=self._view_logs,
            width=150,
            height=40,
            font=("Arial", 12, "bold")
        )
        self.logs_button.pack(side="left", padx=5)
        
        # Add initial message
        self.activity_feed.add_event(
            "SYSTEM",
            "File Integrity Checker initialized. Select a folder to begin.",
            "INFO"
        )
    
    def _browse_folder(self):
        """Browse for folder to monitor"""
        folder = filedialog.askdirectory(title="Select Folder to Monitor")
        if folder:
            self.folder_entry.delete(0, "end")
            self.folder_entry.insert(0, folder)
            self.monitored_folder = Path(folder)
            
            self.activity_feed.add_event(
                "FOLDER_SELECTED",
                f"Selected folder: {Path(folder).name}",
                "INFO"
            )
            
            # Auto-load existing baseline
            try:
                latest_baseline = self.baseline_manager.get_latest_baseline(self.monitored_folder)
                if latest_baseline:
                    metadata, snapshots = self.baseline_manager._load_baseline(latest_baseline)
                    self.baseline_hashes = {snap.path: snap.hash for snap in snapshots.values()}
                    
                    self.activity_feed.add_event(
                        "BASELINE_LOADED",
                        f"Loaded existing baseline (v{metadata.version}) with {len(snapshots)} files",
                        "INFO"
                    )
                else:
                    self.baseline_hashes = {}
                    self.activity_feed.add_event(
                        "NO_BASELINE",
                        "No existing baseline found. Create one to detect changes.",
                        "WARNING"
                    )
            except Exception as e:
                # Show critical alert for baseline failure (likely tampering)
                self.after(0, lambda: self._show_alert_dialog(
                    "Baseline Load Error",
                    f"Failed to load baseline: {e}",
                    "CRITICAL"
                ))
                self._show_error(f"Error loading baseline: {e}")
                self.baseline_hashes = {}
    
    def _show_alert_dialog(self, title, message, severity):
        """Show a generic alert dialog"""
        AlertDialog(
            self,
            title=title,
            message=message,
            severity=severity,
            file_path=Path("BASELINE_DB"),
            recommendations=["Check for unauthorized modifications", "Delete invalid baseline and recreate"]
        )
    
    def _on_algorithm_changed(self, choice: str):
        """Handle algorithm selection change"""
        if "MD5" in choice:
            self.current_algorithm = HashAlgorithm.MD5
        elif "SHA-512" in choice:
            self.current_algorithm = HashAlgorithm.SHA512
        else:
            self.current_algorithm = HashAlgorithm.SHA256
        
        self.activity_feed.add_event(
            "ALGORITHM_CHANGED",
            f"Hash algorithm changed to {self.current_algorithm.name}",
            "INFO"
        )
    
    def _create_baseline(self):
        """Create baseline snapshot"""
        if not self.monitored_folder:
            self._show_error("Please select a folder first")
            return
        
        # Disable button during creation
        self.baseline_button.configure(state="disabled", text="Creating...")
        
        def create_baseline_thread():
            try:
                # Create baseline
                baseline_file = self.baseline_manager.create_baseline(
                    self.monitored_folder,
                    self.current_algorithm,
                    progress_callback=self._baseline_progress
                )
                
                # Load baseline hashes
                metadata, snapshots = self.baseline_manager._load_baseline(baseline_file)
                self.baseline_hashes = {snap.path: snap.hash for snap in snapshots.values()}
                
                # Log event
                self.audit_logger.log_baseline_created(
                    self.monitored_folder,
                    self.current_algorithm.name,
                    metadata.file_count,
                    baseline_file
                )
                
                # Update UI
                self.after(0, lambda: self.activity_feed.add_event(
                    "BASELINE_CREATED",
                    f"✅ Baseline created ({metadata.file_count} files)",
                    "INFO"
                ))
                
                self.after(0, lambda: self.notifier.notify_baseline_created(metadata.file_count))
                
            except Exception as e:
                self.after(0, lambda: self._show_error(f"Failed to create baseline: {e}"))
            finally:
                self.after(0, lambda: self.baseline_button.configure(
                    state="normal",
                    text="📸 Create Baseline"
                ))
        
        # Run in thread
        threading.Thread(target=create_baseline_thread, daemon=True).start()
    
    def _baseline_progress(self, current: int, total: int, filename: str):
        """Baseline creation progress callback"""
        self.after(0, lambda: self.baseline_button.configure(
            text=f"Creating... {current}/{total}"
        ))
    
    def _toggle_monitoring(self):
        """Start or stop monitoring"""
        if not self.monitored_folder:
            self._show_error("Please select a folder first")
            return
        
        if self.file_monitor and self.file_monitor.is_monitoring():
            # Stop monitoring
            self.file_monitor.stop_monitoring()
            self.file_monitor = None
            
            self.monitor_button.configure(
                text="▶️ Start Monitoring",
                fg_color="green",
                hover_color="darkgreen"
            )
            
            self.status_label.configure(text="● STOPPED", text_color="gray")
            
            self.activity_feed.add_event(
                "MONITORING_STOPPED",
                "Monitoring stopped",
                "INFO"
            )
            
            self.audit_logger.log_monitoring_stopped(self.monitored_folder)
            
        else:
            # Start monitoring
            self.file_monitor = FileMonitor(
                algorithm=self.current_algorithm,
                ignore_patterns=set(config.get('monitoring.ignore_patterns', []))
            )
            
            self.file_monitor.start_monitoring(
                self.monitored_folder,
                baseline_hashes=self.baseline_hashes,
                event_callback=self._on_file_event
            )
            
            self.monitor_button.configure(
                text="⏸️ Stop Monitoring",
                fg_color="red",
                hover_color="darkred"
            )
            
            self.status_label.configure(text="● MONITORING ACTIVE", text_color="green")
            
            self.activity_feed.add_event(
                "MONITORING_STARTED",
                f"Now monitoring: {self.monitored_folder.name}",
                "INFO"
            )
            
            self.audit_logger.log_monitoring_started(
                self.monitored_folder,
                self.current_algorithm.name
            )
            
            self.notifier.notify_monitoring_started(self.monitored_folder.name)
    
    def _on_file_event(self, event):
        """Handle file system event"""
        # Log event
        self.audit_logger.log_file_event(event)
        
        # Determine message and severity
        severity = event.threat_assessment.severity.value if event.threat_assessment else "INFO"
        
        event_messages = {
            EventType.FILE_CREATED: f"File created: {event.file_path.name}",
            EventType.FILE_MODIFIED: f"File modified: {event.file_path.name}",
            EventType.FILE_DELETED: f"File deleted: {event.file_path.name}",
            EventType.FILE_MOVED: f"File moved: {event.file_path.name}",
            EventType.INTEGRITY_VIOLATION: f"⚠️ INTEGRITY VIOLATION: {event.file_path.name}"
        }
        
        message = event_messages.get(event.event_type, f"Event: {event.file_path.name}")
        
        # Add to activity feed
        self.after(0, lambda: self.activity_feed.add_event(
            event.event_type.value,
            message,
            severity
        ))
        
        # Show alert for critical events
        if event.threat_assessment and event.threat_assessment.severity in [ThreatSeverity.HIGH, ThreatSeverity.CRITICAL]:
            self.after(0, lambda: self._show_alert(event))
            
            # Send notification
            self.notifier.notify_threat_detected(
                event.file_path,
                event.threat_assessment.get_summary()
            )
    
    def _show_alert(self, event):
        """Show alert dialog for critical events"""
        AlertDialog(
            self,
            title=f"{event.event_type.value}",
            message=f"File: {event.file_path.name}",
            severity=event.threat_assessment.severity.value,
            file_path=event.file_path,
            old_hash=event.old_hash,
            new_hash=event.new_hash,
            recommendations=event.threat_assessment.recommendations
        )
    
    def _view_logs(self):
        """View audit logs"""
        # Simple implementation - could be enhanced with a dedicated log viewer window
        logs = self.audit_logger.read_logs(max_entries=50)
        
        if not logs:
            self._show_error("No logs available")
            return
        
        # Show in activity feed
        self.activity_feed.clear()
        self.activity_feed.add_event(
            "SYSTEM",
            f"Showing last {len(logs)} log entries",
            "INFO"
        )
        
        for log in logs:
            self.activity_feed.add_event(
                log.get('event_type', 'UNKNOWN'),
                log.get('file_path', 'N/A'),
                log.get('severity', 'INFO')
            )
    
    def _show_error(self, message: str):
        """Show error message"""
        self.activity_feed.add_event(
            "ERROR",
            f"❌ {message}",
            "CRITICAL"
        )
    
    def _on_closing(self):
        """Handle window close"""
        # Stop monitoring if active
        if self.file_monitor and self.file_monitor.is_monitoring():
            self.file_monitor.stop_monitoring()
        
        self.destroy()
