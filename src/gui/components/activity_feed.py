"""
Activity Feed Component
Real-time display of file integrity events
"""

import customtkinter as ctk
from datetime import datetime
from typing import List, Dict


class ActivityFeed(ctk.CTkScrollableFrame):
    """Scrollable activity feed for displaying events"""
    
    def __init__(self, parent, **kwargs):
        super().__init__(parent, **kwargs)
        
        self.events: List[Dict] = []
        self.max_events = 100
        
        # Configure grid
        self.grid_columnconfigure(0, weight=1)
    
    def add_event(
        self,
        event_type: str,
        message: str,
        severity: str = "INFO",
        timestamp: datetime = None
    ):
        """
        Add an event to the feed
        
        Args:
            event_type: Type of event
            message: Event message
            severity: Severity level
            timestamp: Event timestamp (defaults to now)
        """
        if timestamp is None:
            timestamp = datetime.now()
        
        # Store event
        event_data = {
            'type': event_type,
            'message': message,
            'severity': severity,
            'timestamp': timestamp
        }
        
        self.events.insert(0, event_data)  # Add to beginning
        
        # Limit number of stored events
        if len(self.events) > self.max_events:
            self.events = self.events[:self.max_events]
        
        # Create event widget
        self._create_event_widget(event_data)
        
        # Remove old widgets if too many
        children = self.winfo_children()
        if len(children) > self.max_events:
            children[-1].destroy()
    
    def _create_event_widget(self, event_data: Dict):
        """Create widget for an event"""
        
        # Severity colors and icons
        severity_config = {
            'INFO': {'color': "#4CAF50", 'icon': "✅", 'bg': "#1a3d1a"},
            'WARNING': {'color': "#FFC107", 'icon': "⚠️", 'bg': "#3d3d1a"},
            'HIGH': {'color': "#FF9800", 'icon': "🔶", 'bg': "#3d2a1a"},
            'CRITICAL': {'color': "#F44336", 'icon': "🔴", 'bg': "#3d1a1a"}
        }
        
        config = severity_config.get(event_data['severity'], severity_config['INFO'])
        
        # Event frame with colored border
        event_frame = ctk.CTkFrame(
            self,
            fg_color=("gray90", "gray20"),
            border_width=3,
            border_color=config['color'],
            corner_radius=8
        )
        event_frame.grid(sticky="ew", padx=5, pady=3)
        event_frame.grid_columnconfigure(1, weight=1)
        
        # Icon
        icon_label = ctk.CTkLabel(
            event_frame,
            text=config['icon'],
            font=("Arial", 16),
            width=30
        )
        icon_label.grid(row=0, column=0, padx=(10, 5), pady=10, sticky="w")
        
        # Message with colored text for high severity
        text_color = config['color'] if event_data['severity'] in ['WARNING', 'HIGH', 'CRITICAL'] else None
        
        message_label = ctk.CTkLabel(
            event_frame,
            text=event_data['message'],
            font=("Arial", 11, "bold" if event_data['severity'] in ['HIGH', 'CRITICAL'] else "normal"),
            anchor="w",
            justify="left",
            text_color=text_color
        )
        message_label.grid(row=0, column=1, padx=5, pady=10, sticky="w")
        
        # Timestamp
        time_str = event_data['timestamp'].strftime("%H:%M:%S")
        time_label = ctk.CTkLabel(
            event_frame,
            text=time_str,
            font=("Arial", 9),
            text_color="gray",
            width=60
        )
        time_label.grid(row=0, column=2, padx=(5, 10), pady=10, sticky="e")
    
    def clear(self):
        """Clear all events"""
        self.events.clear()
        for widget in self.winfo_children():
            widget.destroy()
    
    def get_event_count(self) -> int:
        """Get number of events"""
        return len(self.events)
