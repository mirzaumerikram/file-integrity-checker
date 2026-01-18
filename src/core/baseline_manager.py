"""
Baseline Manager Module
Creates and manages trusted baseline snapshots of folder states for integrity comparison

A baseline is a snapshot of all files in a monitored folder with their hash values.
This allows detection of unauthorized changes by comparing current state against the baseline.
"""

import json
import time
from pathlib import Path
from typing import Dict, List, Optional, Set
from datetime import datetime
from dataclasses import dataclass, asdict
from core.hash_engine import HashEngine, HashAlgorithm


@dataclass
class FileSnapshot:
    """Represents a single file's snapshot"""
    path: str
    hash: str
    size: int
    modified_time: float
    
    def to_dict(self) -> dict:
        """Convert to dictionary"""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: dict) -> 'FileSnapshot':
        """Create from dictionary"""
        return cls(**data)


@dataclass
class BaselineMetadata:
    """Metadata for a baseline snapshot"""
    created_at: str
    algorithm: str
    folder_path: str
    file_count: int
    total_size_bytes: int
    version: int
    
    def to_dict(self) -> dict:
        """Convert to dictionary"""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: dict) -> 'BaselineMetadata':
        """Create from dictionary"""
        return cls(**data)


@dataclass
class ComparisonResult:
    """Result of baseline comparison"""
    new_files: List[str]
    modified_files: List[Dict[str, str]]  # [{path, old_hash, new_hash}]
    deleted_files: List[str]
    unchanged_files: List[str]
    
    def has_changes(self) -> bool:
        """Check if any changes detected"""
        return bool(self.new_files or self.modified_files or self.deleted_files)
    
    def get_summary(self) -> str:
        """Get human-readable summary"""
        if not self.has_changes():
            return "No changes detected - Integrity verified ✓"
        
        parts = []
        if self.new_files:
            parts.append(f"{len(self.new_files)} new file(s)")
        if self.modified_files:
            parts.append(f"{len(self.modified_files)} modified file(s)")
        if self.deleted_files:
            parts.append(f"{len(self.deleted_files)} deleted file(s)")
        
        return f"Changes detected: {', '.join(parts)}"


class BaselineManager:
    """
    Manages baseline snapshots for file integrity monitoring
    """
    
    def __init__(self, baseline_dir: Path, ignore_patterns: Optional[List[str]] = None):
        """
        Initialize baseline manager
        
        Args:
            baseline_dir: Directory to store baseline files
            ignore_patterns: List of glob patterns to ignore (e.g., *.tmp, *.log)
        """
        self.baseline_dir = Path(baseline_dir)
        self.baseline_dir.mkdir(parents=True, exist_ok=True)
        self.ignore_patterns = ignore_patterns or []
    
    def create_baseline(
        self, 
        folder_path: Path, 
        algorithm: HashAlgorithm = HashAlgorithm.SHA256,
        progress_callback: Optional[callable] = None
    ) -> Path:
        """
        Create a baseline snapshot of a folder
        
        Args:
            folder_path: Path to folder to snapshot
            algorithm: Hash algorithm to use
            progress_callback: Optional callback(current, total, filename) for progress updates
            
        Returns:
            Path to created baseline file
        """
        if not folder_path.exists():
            raise FileNotFoundError(f"Folder not found: {folder_path}")
        
        if not folder_path.is_dir():
            raise ValueError(f"Path is not a directory: {folder_path}")
        
        # Get all files in folder (recursively)
        all_files = self._get_all_files(folder_path)
        total_files = len(all_files)
        
        if total_files == 0:
            raise ValueError(f"No files found in folder: {folder_path}")
        
        # Calculate hashes for all files
        hash_engine = HashEngine(algorithm)
        snapshots: Dict[str, FileSnapshot] = {}
        total_size = 0
        
        for idx, file_path in enumerate(all_files, 1):
            try:
                # Calculate hash
                file_hash = hash_engine.calculate_hash_quick(file_path)
                file_stat = file_path.stat()
                
                # Create snapshot
                relative_path = str(file_path.relative_to(folder_path))
                snapshot = FileSnapshot(
                    path=relative_path,
                    hash=file_hash,
                    size=file_stat.st_size,
                    modified_time=file_stat.st_mtime
                )
                
                snapshots[relative_path] = snapshot
                total_size += file_stat.st_size
                
                # Progress callback
                if progress_callback:
                    progress_callback(idx, total_files, relative_path)
                    
            except Exception as e:
                print(f"Warning: Could not hash {file_path}: {e}")
                continue
        
        # Create metadata
        metadata = BaselineMetadata(
            created_at=datetime.now().isoformat(),
            algorithm=algorithm.name,
            folder_path=str(folder_path.absolute()),
            file_count=len(snapshots),
            total_size_bytes=total_size,
            version=self._get_next_version(folder_path)
        )
        
        # Save baseline
        baseline_file = self._save_baseline(folder_path, metadata, snapshots)
        
        return baseline_file
    
    def compare_with_baseline(
        self, 
        folder_path: Path, 
        baseline_file: Optional[Path] = None
    ) -> ComparisonResult:
        """
        Compare current folder state with baseline
        
        Args:
            folder_path: Path to folder to check
            baseline_file: Path to baseline file (uses latest if None)
            
        Returns:
            ComparisonResult with detected changes
        """
        # Load baseline
        if baseline_file is None:
            baseline_file = self.get_latest_baseline(folder_path)
            if baseline_file is None:
                raise ValueError(f"No baseline found for folder: {folder_path}")
        
        metadata, baseline_snapshots = self._load_baseline(baseline_file)
        
        # Get current state
        current_files = self._get_all_files(folder_path)
        hash_engine = HashEngine(HashAlgorithm.from_string(metadata.algorithm))
        
        # Build current snapshot
        current_snapshots: Dict[str, str] = {}
        for file_path in current_files:
            try:
                relative_path = str(file_path.relative_to(folder_path))
                file_hash = hash_engine.calculate_hash_quick(file_path)
                current_snapshots[relative_path] = file_hash
            except Exception as e:
                print(f"Warning: Could not hash {file_path}: {e}")
                continue
        
        # Compare
        baseline_paths = set(baseline_snapshots.keys())
        current_paths = set(current_snapshots.keys())
        
        # Find new files
        new_files = list(current_paths - baseline_paths)
        
        # Find deleted files
        deleted_files = list(baseline_paths - current_paths)
        
        # Find modified files
        modified_files = []
        unchanged_files = []
        
        for path in baseline_paths & current_paths:
            baseline_hash = baseline_snapshots[path].hash
            current_hash = current_snapshots[path]
            
            if baseline_hash != current_hash:
                modified_files.append({
                    'path': path,
                    'old_hash': baseline_hash,
                    'new_hash': current_hash
                })
            else:
                unchanged_files.append(path)
        
        return ComparisonResult(
            new_files=sorted(new_files),
            modified_files=modified_files,
            deleted_files=sorted(deleted_files),
            unchanged_files=sorted(unchanged_files)
        )
    
    def get_latest_baseline(self, folder_path: Path) -> Optional[Path]:
        """
        Get the latest baseline file for a folder
        
        Args:
            folder_path: Path to folder
            
        Returns:
            Path to latest baseline file, or None if no baseline exists
        """
        baseline_pattern = self._get_baseline_filename(folder_path, "*")
        matching_files = list(self.baseline_dir.glob(baseline_pattern))
        
        if not matching_files:
            return None
        
        # Sort by modification time (newest first)
        matching_files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        return matching_files[0]
    
    def list_baselines(self, folder_path: Path) -> List[Dict]:
        """
        List all baselines for a folder
        
        Args:
            folder_path: Path to folder
            
        Returns:
            List of baseline information dictionaries
        """
        baseline_pattern = self._get_baseline_filename(folder_path, "*")
        matching_files = list(self.baseline_dir.glob(baseline_pattern))
        
        baselines = []
        for baseline_file in matching_files:
            try:
                metadata, _ = self._load_baseline(baseline_file)
                baselines.append({
                    'file': baseline_file,
                    'metadata': metadata.to_dict()
                })
            except Exception as e:
                print(f"Warning: Could not load baseline {baseline_file}: {e}")
                continue
        
        # Sort by creation time (newest first)
        baselines.sort(key=lambda b: b['metadata']['created_at'], reverse=True)
        return baselines
    
    def delete_baseline(self, baseline_file: Path):
        """Delete a baseline file"""
        if baseline_file.exists():
            baseline_file.unlink()
    
    def _get_all_files(self, folder_path: Path) -> List[Path]:
        """
        Get all files in folder (recursively), excluding ignored patterns
        
        Args:
            folder_path: Path to folder
            
        Returns:
            List of file paths
        """
        all_files = []
        
        for item in folder_path.rglob('*'):
            if item.is_file():
                # Check if file matches ignore patterns
                if not self._should_ignore(item):
                    all_files.append(item)
        
        return all_files
    
    def _should_ignore(self, file_path: Path) -> bool:
        """Check if file should be ignored based on patterns"""
        for pattern in self.ignore_patterns:
            if file_path.match(pattern):
                return True
        return False
    
    def _get_baseline_filename(self, folder_path: Path, version: str = None) -> str:
        """Generate baseline filename"""
        # Create safe folder name (replace invalid chars)
        folder_name = folder_path.name or "root"
        safe_name = "".join(c if c.isalnum() else "_" for c in folder_name)
        
        if version:
            return f"baseline_{safe_name}_v{version}.json"
        else:
            return f"baseline_{safe_name}_v*.json"
    
    def _get_next_version(self, folder_path: Path) -> int:
        """Get next version number for baseline"""
        existing = self.list_baselines(folder_path)
        if not existing:
            return 1
        
        max_version = max(b['metadata']['version'] for b in existing)
        return max_version + 1
    
    def _save_baseline(
        self, 
        folder_path: Path, 
        metadata: BaselineMetadata, 
        snapshots: Dict[str, FileSnapshot]
    ) -> Path:
        """Save baseline to file"""
        baseline_file = self.baseline_dir / self._get_baseline_filename(
            folder_path, 
            str(metadata.version)
        )
        
        # Convert snapshots to dict
        snapshots_dict = {
            path: snapshot.to_dict() 
            for path, snapshot in snapshots.items()
        }
        
        # Create baseline data
        baseline_data = {
            'metadata': metadata.to_dict(),
            'snapshots': snapshots_dict
        }
        
        # Save to JSON
        with open(baseline_file, 'w', encoding='utf-8') as f:
            json.dump(baseline_data, f, indent=2)
        
        return baseline_file
    
    def _load_baseline(self, baseline_file: Path) -> tuple[BaselineMetadata, Dict[str, FileSnapshot]]:
        """Load baseline from file"""
        with open(baseline_file, 'r', encoding='utf-8') as f:
            baseline_data = json.load(f)
        
        metadata = BaselineMetadata.from_dict(baseline_data['metadata'])
        
        snapshots = {
            path: FileSnapshot.from_dict(snapshot_dict)
            for path, snapshot_dict in baseline_data['snapshots'].items()
        }
        
        return metadata, snapshots
