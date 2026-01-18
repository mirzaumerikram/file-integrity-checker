"""
Alert Dialog Component
Modal dialog for displaying security alerts
"""

import customtkinter as ctk
from pathlib import Path
from typing import Optional


class AlertDialog(ctk.CTkToplevel):
    """Modal alert dialog for security events"""
    
    def __init__(
        self,
        parent,
        title: str,
        message: str,
        severity: str = "INFO",
        file_path: Optional[Path] = None,
        old_hash: Optional[str] = None,
        new_hash: Optional[str] = None,
        recommendations: Optional[list] = None
    ):
        super().__init__(parent)
        
        self.severity = severity
        self.file_path = file_path
        
        # Configure window
        self.title(f"Security Alert - {severity}")
        self.geometry("600x400")
        self.resizable(False, False)
        
        # Make modal
        self.transient(parent)
        self.grab_set()
        
        # Configure colors based on severity
        severity_colors = {
            'INFO': "#4CAF50",
            'WARNING': "#FFC107",
            'HIGH': "#FF9800",
            'CRITICAL': "#F44336"
        }
        
        self.severity_color = severity_colors.get(severity, "#4CAF50")
        
        # Create UI
        self._create_ui(title, message, old_hash, new_hash, recommendations)
        
        # Center on parent
        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - (self.winfo_width() // 2)
        y = parent.winfo_y() + (parent.winfo_height() // 2) - (self.winfo_height() // 2)
        self.geometry(f"+{x}+{y}")
    
    def _create_ui(self, title, message, old_hash, new_hash, recommendations):
        """Create dialog UI"""
        
        # Header with severity indicator
        header_frame = ctk.CTkFrame(self, fg_color=self.severity_color, corner_radius=0)
        header_frame.pack(fill="x", padx=0, pady=0)
        
        severity_label = ctk.CTkLabel(
            header_frame,
            text=f"⚠️ {self.severity}",
            font=("Arial", 20, "bold"),
            text_color="white"
        )
        severity_label.pack(pady=15)
        
        # Content frame
        content_frame = ctk.CTkFrame(self, fg_color="transparent")
        content_frame.pack(fill="both", expand=True, padx=20, pady=20)
        
        # Title
        title_label = ctk.CTkLabel(
            content_frame,
            text=title,
            font=("Arial", 16, "bold"),
            wraplength=550
        )
        title_label.pack(pady=(0, 10))
        
        # Message
        message_label = ctk.CTkLabel(
            content_frame,
            text=message,
            font=("Arial", 12),
            wraplength=550,
            justify="left"
        )
        message_label.pack(pady=(0, 15))
        
        # File details if provided
        if self.file_path:
            details_frame = ctk.CTkFrame(content_frame)
            details_frame.pack(fill="x", pady=(0, 15))
            
            ctk.CTkLabel(
                details_frame,
                text=f"File: {self.file_path.name}",
                font=("Arial", 11)
            ).pack(anchor="w", padx=10, pady=5)
            
            if old_hash and new_hash:
                ctk.CTkLabel(
                    details_frame,
                    text=f"Old Hash: {old_hash[:32]}...",
                    font=("Courier", 9),
                    text_color="gray"
                ).pack(anchor="w", padx=10, pady=2)
                
                ctk.CTkLabel(
                    details_frame,
                    text=f"New Hash: {new_hash[:32]}...",
                    font=("Courier", 9),
                    text_color="gray"
                ).pack(anchor="w", padx=10, pady=2)
        
        # Recommendations
        if recommendations:
            rec_label = ctk.CTkLabel(
                content_frame,
                text="Recommendations:",
                font=("Arial", 12, "bold")
            )
            rec_label.pack(anchor="w", pady=(0, 5))
            
            for rec in recommendations[:3]:  # Show max 3 recommendations
                ctk.CTkLabel(
                    content_frame,
                    text=f"• {rec}",
                    font=("Arial", 10),
                    wraplength=550,
                    justify="left"
                ).pack(anchor="w", padx=10)
        
        # Button frame
        button_frame = ctk.CTkFrame(self, fg_color="transparent")
        button_frame.pack(fill="x", padx=20, pady=(0, 20))
        
        # OK button
        ok_button = ctk.CTkButton(
            button_frame,
            text="OK",
            command=self.destroy,
            width=120,
            height=35,
            fg_color=self.severity_color,
            hover_color=self._darken_color(self.severity_color)
        )
        ok_button.pack(side="right")
    
    def _darken_color(self, hex_color: str) -> str:
        """Darken a hex color by 20%"""
        # Simple darkening - reduce each RGB component
        hex_color = hex_color.lstrip('#')
        r, g, b = tuple(int(hex_color[i:i+2], 16) for i in (0, 2, 4))
        r, g, b = int(r * 0.8), int(g * 0.8), int(b * 0.8)
        return f"#{r:02x}{g:02x}{b:02x}"
