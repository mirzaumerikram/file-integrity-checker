"""
Configuration Manager
Loads and manages application configuration from YAML file
"""

import yaml
import os
from pathlib import Path
from typing import Dict, Any


class Config:
    """Singleton configuration manager"""
    
    _instance = None
    _config: Dict[str, Any] = {}
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(Config, cls).__new__(cls)
            cls._instance._load_config()
        return cls._instance
    
    def _load_config(self):
        """Load configuration from YAML file"""
        # Get project root directory
        project_root = Path(__file__).parent.parent.parent
        config_path = project_root / "config.yaml"
        
        if config_path.exists():
            with open(config_path, 'r', encoding='utf-8') as f:
                self._config = yaml.safe_load(f)
        else:
            # Default configuration
            self._config = {
                'app': {
                    'name': 'File Integrity Checker',
                    'version': '1.0.0',
                    'theme': 'dark-blue'
                },
                'monitoring': {
                    'default_algorithm': 'SHA-256',
                    'recursive': True,
                    'ignore_patterns': ['*.tmp', '*.log', '*.swp']
                },
                'alerts': {
                    'enable_sound': True,
                    'enable_notifications': True
                }
            }
    
    def get(self, key_path: str, default=None):
        """
        Get configuration value using dot notation
        Example: config.get('monitoring.default_algorithm')
        """
        keys = key_path.split('.')
        value = self._config
        
        for key in keys:
            if isinstance(value, dict) and key in value:
                value = value[key]
            else:
                return default
        
        return value
    
    def get_all(self) -> Dict[str, Any]:
        """Get entire configuration dictionary"""
        return self._config.copy()


# Global config instance
config = Config()
