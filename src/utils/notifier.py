"""
Notifier Module
Desktop and sound notifications for security alerts
"""

from pathlib import Path
from typing import Optional
try:
    from plyer import notification
    PLYER_AVAILABLE = True
except ImportError:
    PLYER_AVAILABLE = False

try:
    import winsound
    WINSOUND_AVAILABLE = True
except ImportError:
    WINSOUND_AVAILABLE = False


class Notifier:
    """
    Handles desktop notifications and sound alerts
    """
    
    def __init__(self, enable_sound: bool = True, enable_notifications: bool = True):
        """
        Initialize notifier
        
        Args:
            enable_sound: Enable sound alerts
            enable_notifications: Enable desktop notifications
        """
        self.enable_sound = enable_sound and WINSOUND_AVAILABLE
        self.enable_notifications = enable_notifications and PLYER_AVAILABLE
    
    def notify(
        self,
        title: str,
        message: str,
        severity: str = "INFO",
        timeout: int = 10
    ):
        """
        Send a desktop notification
        
        Args:
            title: Notification title
            message: Notification message
            severity: Severity level (INFO, WARNING, HIGH, CRITICAL)
            timeout: Notification timeout in seconds
        """
        if not self.enable_notifications:
            return
        
        try:
            # Determine icon based on severity
            app_icon = None  # Can be set to path of .ico file
            
            notification.notify(
                title=title,
                message=message,
                app_name="File Integrity Checker",
                app_icon=app_icon,
                timeout=timeout
            )
        except Exception as e:
            print(f"Failed to send notification: {e}")
    
    def play_alert_sound(self, severity: str = "INFO"):
        """
        Play an alert sound based on severity
        
        Args:
            severity: Severity level (INFO, WARNING, HIGH, CRITICAL)
        """
        if not self.enable_sound:
            return
        
        try:
            if WINSOUND_AVAILABLE:
                # Map severity to Windows system sounds
                sound_map = {
                    'INFO': winsound.MB_OK,
                    'WARNING': winsound.MB_ICONEXCLAMATION,
                    'HIGH': winsound.MB_ICONEXCLAMATION,
                    'CRITICAL': winsound.MB_ICONHAND
                }
                
                sound_type = sound_map.get(severity, winsound.MB_OK)
                winsound.MessageBeep(sound_type)
        except Exception as e:
            print(f"Failed to play sound: {e}")
    
    def notify_file_created(self, file_path: Path, severity: str = "INFO"):
        """Notify about file creation"""
        self.notify(
            title="File Created",
            message=f"New file detected: {file_path.name}",
            severity=severity
        )
        self.play_alert_sound(severity)
    
    def notify_file_modified(self, file_path: Path, severity: str = "WARNING"):
        """Notify about file modification"""
        self.notify(
            title="File Modified",
            message=f"File changed: {file_path.name}",
            severity=severity
        )
        self.play_alert_sound(severity)
    
    def notify_file_deleted(self, file_path: Path, severity: str = "WARNING"):
        """Notify about file deletion"""
        self.notify(
            title="File Deleted",
            message=f"File removed: {file_path.name}",
            severity=severity
        )
        self.play_alert_sound(severity)
    
    def notify_integrity_violation(self, file_path: Path):
        """Notify about integrity violation"""
        self.notify(
            title="🔴 SECURITY ALERT: INTEGRITY VIOLATION",
            message=f"Unauthorized change detected: {file_path.name}",
            severity="CRITICAL",
            timeout=30
        )
        self.play_alert_sound("CRITICAL")
    
    def notify_threat_detected(self, file_path: Path, threat_description: str):
        """Notify about threat detection"""
        self.notify(
            title="🔴 SECURITY ALERT: THREAT DETECTED",
            message=f"{file_path.name}: {threat_description}",
            severity="CRITICAL",
            timeout=30
        )
        self.play_alert_sound("CRITICAL")
    
    def notify_baseline_created(self, file_count: int):
        """Notify about baseline creation"""
        self.notify(
            title="Baseline Created",
            message=f"Successfully created baseline with {file_count} files",
            severity="INFO"
        )
    
    def notify_monitoring_started(self, folder_name: str):
        """Notify about monitoring start"""
        self.notify(
            title="Monitoring Started",
            message=f"Now monitoring: {folder_name}",
            severity="INFO"
        )
