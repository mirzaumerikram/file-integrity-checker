"""
Unit tests for Baseline Manager
Tests baseline creation, comparison, and versioning
"""

import pytest
from pathlib import Path
import tempfile
import shutil
import os
from src.core.baseline_manager import (
    BaselineManager,
    FileSnapshot,
    BaselineMetadata,
    ComparisonResult
)
from src.core.hash_engine import HashAlgorithm


class TestBaselineManager:
    """Test BaselineManager functionality"""
    
    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory with test files"""
        temp_path = Path(tempfile.mkdtemp())
        
        # Create test files
        (temp_path / "file1.txt").write_text("Content of file 1")
        (temp_path / "file2.txt").write_text("Content of file 2")
        
        # Create subdirectory with files
        subdir = temp_path / "subdir"
        subdir.mkdir()
        (subdir / "file3.txt").write_text("Content of file 3")
        
        yield temp_path
        
        # Cleanup
        shutil.rmtree(temp_path)
    
    @pytest.fixture
    def baseline_dir(self):
        """Create a temporary directory for baselines"""
        temp_path = Path(tempfile.mkdtemp())
        yield temp_path
        shutil.rmtree(temp_path)
    
    @pytest.fixture
    def manager(self, baseline_dir):
        """Create a BaselineManager instance"""
        return BaselineManager(baseline_dir)
    
    def test_create_baseline(self, manager, temp_dir):
        """Test baseline creation"""
        baseline_file = manager.create_baseline(temp_dir, HashAlgorithm.SHA256)
        
        assert baseline_file.exists()
        assert baseline_file.suffix == '.json'
        
        # Load and verify baseline
        metadata, snapshots = manager._load_baseline(baseline_file)
        
        assert metadata.file_count == 3  # 3 files total
        assert metadata.algorithm == 'SHA256'
        assert len(snapshots) == 3
        
        # Verify file paths
        assert 'file1.txt' in snapshots
        assert 'file2.txt' in snapshots
        assert 'subdir/file3.txt' in snapshots or 'subdir\\file3.txt' in snapshots
    
    def test_create_baseline_with_progress(self, manager, temp_dir):
        """Test baseline creation with progress callback"""
        progress_calls = []
        
        def progress_callback(current, total, filename):
            progress_calls.append((current, total, filename))
        
        baseline_file = manager.create_baseline(
            temp_dir, 
            HashAlgorithm.SHA256,
            progress_callback=progress_callback
        )
        
        assert len(progress_calls) == 3  # 3 files
        assert progress_calls[-1][0] == 3  # Last call should be file 3 of 3
        assert progress_calls[-1][1] == 3
    
    def test_compare_no_changes(self, manager, temp_dir):
        """Test comparison when no changes have been made"""
        # Create baseline
        baseline_file = manager.create_baseline(temp_dir)
        
        # Compare immediately (no changes)
        result = manager.compare_with_baseline(temp_dir, baseline_file)
        
        assert not result.has_changes()
        assert len(result.new_files) == 0
        assert len(result.modified_files) == 0
        assert len(result.deleted_files) == 0
        assert len(result.unchanged_files) == 3
        assert "No changes detected" in result.get_summary()
    
    def test_compare_new_file(self, manager, temp_dir):
        """Test detection of new files"""
        # Create baseline
        baseline_file = manager.create_baseline(temp_dir)
        
        # Add new file
        (temp_dir / "new_file.txt").write_text("New content")
        
        # Compare
        result = manager.compare_with_baseline(temp_dir, baseline_file)
        
        assert result.has_changes()
        assert len(result.new_files) == 1
        assert 'new_file.txt' in result.new_files
        assert "1 new file(s)" in result.get_summary()
    
    def test_compare_modified_file(self, manager, temp_dir):
        """Test detection of modified files"""
        # Create baseline
        baseline_file = manager.create_baseline(temp_dir)
        
        # Modify file
        (temp_dir / "file1.txt").write_text("Modified content")
        
        # Compare
        result = manager.compare_with_baseline(temp_dir, baseline_file)
        
        assert result.has_changes()
        assert len(result.modified_files) == 1
        assert result.modified_files[0]['path'] == 'file1.txt'
        assert result.modified_files[0]['old_hash'] != result.modified_files[0]['new_hash']
        assert "1 modified file(s)" in result.get_summary()
    
    def test_compare_deleted_file(self, manager, temp_dir):
        """Test detection of deleted files"""
        # Create baseline
        baseline_file = manager.create_baseline(temp_dir)
        
        # Delete file
        (temp_dir / "file1.txt").unlink()
        
        # Compare
        result = manager.compare_with_baseline(temp_dir, baseline_file)
        
        assert result.has_changes()
        assert len(result.deleted_files) == 1
        assert 'file1.txt' in result.deleted_files
        assert "1 deleted file(s)" in result.get_summary()
    
    def test_compare_multiple_changes(self, manager, temp_dir):
        """Test detection of multiple types of changes"""
        # Create baseline
        baseline_file = manager.create_baseline(temp_dir)
        
        # Make multiple changes
        (temp_dir / "file1.txt").write_text("Modified")  # Modified
        (temp_dir / "file2.txt").unlink()  # Deleted
        (temp_dir / "new_file.txt").write_text("New")  # New
        
        # Compare
        result = manager.compare_with_baseline(temp_dir, baseline_file)
        
        assert result.has_changes()
        assert len(result.new_files) == 1
        assert len(result.modified_files) == 1
        assert len(result.deleted_files) == 1
        
        summary = result.get_summary()
        assert "1 new file(s)" in summary
        assert "1 modified file(s)" in summary
        assert "1 deleted file(s)" in summary
    
    def test_baseline_versioning(self, manager, temp_dir):
        """Test baseline version management"""
        # Create first baseline
        baseline1 = manager.create_baseline(temp_dir)
        
        # Create second baseline
        baseline2 = manager.create_baseline(temp_dir)
        
        # Load metadata
        meta1, _ = manager._load_baseline(baseline1)
        meta2, _ = manager._load_baseline(baseline2)
        
        assert meta1.version == 1
        assert meta2.version == 2
    
    def test_get_latest_baseline(self, manager, temp_dir):
        """Test getting latest baseline"""
        # No baseline exists
        assert manager.get_latest_baseline(temp_dir) is None
        
        # Create baselines
        baseline1 = manager.create_baseline(temp_dir)
        baseline2 = manager.create_baseline(temp_dir)
        
        # Get latest
        latest = manager.get_latest_baseline(temp_dir)
        assert latest == baseline2
    
    def test_list_baselines(self, manager, temp_dir):
        """Test listing all baselines"""
        # Create multiple baselines
        manager.create_baseline(temp_dir)
        manager.create_baseline(temp_dir)
        manager.create_baseline(temp_dir)
        
        # List baselines
        baselines = manager.list_baselines(temp_dir)
        
        assert len(baselines) == 3
        
        # Verify sorted by newest first
        versions = [b['metadata']['version'] for b in baselines]
        assert versions == [3, 2, 1]
    
    def test_delete_baseline(self, manager, temp_dir):
        """Test baseline deletion"""
        baseline_file = manager.create_baseline(temp_dir)
        
        assert baseline_file.exists()
        
        manager.delete_baseline(baseline_file)
        
        assert not baseline_file.exists()
    
    def test_ignore_patterns(self, baseline_dir, temp_dir):
        """Test file ignore patterns"""
        # Create files to ignore
        (temp_dir / "test.tmp").write_text("Temporary")
        (temp_dir / "test.log").write_text("Log file")
        
        # Create manager with ignore patterns
        manager = BaselineManager(baseline_dir, ignore_patterns=['*.tmp', '*.log'])
        
        # Create baseline
        baseline_file = manager.create_baseline(temp_dir)
        
        # Load baseline
        metadata, snapshots = manager._load_baseline(baseline_file)
        
        # Should only have the 3 original .txt files, not .tmp or .log
        assert metadata.file_count == 3
        assert 'test.tmp' not in snapshots
        assert 'test.log' not in snapshots
    
    def test_different_algorithms(self, manager, temp_dir):
        """Test baseline creation with different algorithms"""
        # Create baselines with different algorithms
        baseline_md5 = manager.create_baseline(temp_dir, HashAlgorithm.MD5)
        baseline_sha256 = manager.create_baseline(temp_dir, HashAlgorithm.SHA256)
        baseline_sha512 = manager.create_baseline(temp_dir, HashAlgorithm.SHA512)
        
        # Load and verify
        meta_md5, snaps_md5 = manager._load_baseline(baseline_md5)
        meta_sha256, snaps_sha256 = manager._load_baseline(baseline_sha256)
        meta_sha512, snaps_sha512 = manager._load_baseline(baseline_sha512)
        
        assert meta_md5.algorithm == 'MD5'
        assert meta_sha256.algorithm == 'SHA256'
        assert meta_sha512.algorithm == 'SHA512'
        
        # Verify hash lengths are different
        file1_md5 = snaps_md5['file1.txt'].hash
        file1_sha256 = snaps_sha256['file1.txt'].hash
        file1_sha512 = snaps_sha512['file1.txt'].hash
        
        assert len(file1_md5) == 32  # MD5
        assert len(file1_sha256) == 64  # SHA-256
        assert len(file1_sha512) == 128  # SHA-512


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
