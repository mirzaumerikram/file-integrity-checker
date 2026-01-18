"""
Unit tests for Hash Engine
Tests hash calculation, algorithm comparison, and error handling
"""

import pytest
from pathlib import Path
import tempfile
import os
from src.core.hash_engine import (
    HashEngine, 
    HashAlgorithm, 
    calculate_md5, 
    calculate_sha256,
    calculate_sha512
)


class TestHashAlgorithm:
    """Test HashAlgorithm enum"""
    
    def test_from_string_valid(self):
        """Test converting valid strings to HashAlgorithm"""
        assert HashAlgorithm.from_string("MD5") == HashAlgorithm.MD5
        assert HashAlgorithm.from_string("SHA-256") == HashAlgorithm.SHA256
        assert HashAlgorithm.from_string("sha256") == HashAlgorithm.SHA256
        assert HashAlgorithm.from_string("SHA512") == HashAlgorithm.SHA512
    
    def test_from_string_invalid(self):
        """Test invalid algorithm string raises error"""
        with pytest.raises(ValueError):
            HashAlgorithm.from_string("INVALID")
    
    def test_display_names(self):
        """Test display names are user-friendly"""
        assert "MD5" in HashAlgorithm.MD5.get_display_name()
        assert "SHA-256" in HashAlgorithm.SHA256.get_display_name()
        assert "SHA-512" in HashAlgorithm.SHA512.get_display_name()


class TestHashEngine:
    """Test HashEngine functionality"""
    
    @pytest.fixture
    def temp_file(self):
        """Create a temporary test file"""
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
            f.write("Hello, World! This is a test file for hash calculation.")
            temp_path = Path(f.name)
        
        yield temp_path
        
        # Cleanup
        if temp_path.exists():
            os.unlink(temp_path)
    
    @pytest.fixture
    def large_temp_file(self):
        """Create a large temporary file (5MB) to test chunked reading"""
        with tempfile.NamedTemporaryFile(mode='wb', delete=False) as f:
            # Write 5MB of data
            data = b"A" * (1024 * 1024)  # 1MB
            for _ in range(5):
                f.write(data)
            temp_path = Path(f.name)
        
        yield temp_path
        
        # Cleanup
        if temp_path.exists():
            os.unlink(temp_path)
    
    def test_hash_engine_initialization(self):
        """Test hash engine can be initialized with different algorithms"""
        engine_md5 = HashEngine(HashAlgorithm.MD5)
        assert engine_md5.algorithm == HashAlgorithm.MD5
        
        engine_sha256 = HashEngine(HashAlgorithm.SHA256)
        assert engine_sha256.algorithm == HashAlgorithm.SHA256
        
        engine_sha512 = HashEngine(HashAlgorithm.SHA512)
        assert engine_sha512.algorithm == HashAlgorithm.SHA512
    
    def test_calculate_hash_md5(self, temp_file):
        """Test MD5 hash calculation"""
        engine = HashEngine(HashAlgorithm.MD5)
        hash_value, calc_time = engine.calculate_hash(temp_file)
        
        # Verify hash is 32 characters (MD5 hex digest)
        assert len(hash_value) == 32
        assert calc_time >= 0
        
        # Verify hash is consistent
        hash_value2 = engine.calculate_hash_quick(temp_file)
        assert hash_value == hash_value2
    
    def test_calculate_hash_sha256(self, temp_file):
        """Test SHA-256 hash calculation"""
        engine = HashEngine(HashAlgorithm.SHA256)
        hash_value, calc_time = engine.calculate_hash(temp_file)
        
        # Verify hash is 64 characters (SHA-256 hex digest)
        assert len(hash_value) == 64
        assert calc_time >= 0
    
    def test_calculate_hash_sha512(self, temp_file):
        """Test SHA-512 hash calculation"""
        engine = HashEngine(HashAlgorithm.SHA512)
        hash_value, calc_time = engine.calculate_hash(temp_file)
        
        # Verify hash is 128 characters (SHA-512 hex digest)
        assert len(hash_value) == 128
        assert calc_time >= 0
    
    def test_large_file_handling(self, large_temp_file):
        """Test that large files are handled correctly with chunked reading"""
        engine = HashEngine(HashAlgorithm.SHA256)
        hash_value, calc_time = engine.calculate_hash(large_temp_file)
        
        assert len(hash_value) == 64
        assert calc_time >= 0
        
        # Verify file size
        file_size_mb = large_temp_file.stat().st_size / (1024 * 1024)
        assert file_size_mb >= 5
    
    def test_file_not_found(self):
        """Test error handling for non-existent file"""
        engine = HashEngine(HashAlgorithm.SHA256)
        non_existent = Path("this_file_does_not_exist.txt")
        
        with pytest.raises(FileNotFoundError):
            engine.calculate_hash(non_existent)
    
    def test_verify_hash_correct(self, temp_file):
        """Test hash verification with correct hash"""
        engine = HashEngine(HashAlgorithm.SHA256)
        correct_hash = engine.calculate_hash_quick(temp_file)
        
        assert engine.verify_hash(temp_file, correct_hash) is True
    
    def test_verify_hash_incorrect(self, temp_file):
        """Test hash verification with incorrect hash"""
        engine = HashEngine(HashAlgorithm.SHA256)
        incorrect_hash = "0" * 64
        
        assert engine.verify_hash(temp_file, incorrect_hash) is False
    
    def test_hash_changes_when_content_changes(self, temp_file):
        """Test that hash changes when file content changes"""
        engine = HashEngine(HashAlgorithm.SHA256)
        
        # Get initial hash
        hash1 = engine.calculate_hash_quick(temp_file)
        
        # Modify file
        with open(temp_file, 'a') as f:
            f.write("\nAdditional content")
        
        # Get new hash
        hash2 = engine.calculate_hash_quick(temp_file)
        
        # Hashes should be different
        assert hash1 != hash2
    
    def test_different_algorithms_produce_different_hashes(self, temp_file):
        """Test that different algorithms produce different hash values"""
        md5_hash = HashEngine(HashAlgorithm.MD5).calculate_hash_quick(temp_file)
        sha256_hash = HashEngine(HashAlgorithm.SHA256).calculate_hash_quick(temp_file)
        sha512_hash = HashEngine(HashAlgorithm.SHA512).calculate_hash_quick(temp_file)
        
        # All hashes should be different
        assert md5_hash != sha256_hash
        assert sha256_hash != sha512_hash
        assert md5_hash != sha512_hash
        
        # Verify lengths
        assert len(md5_hash) == 32
        assert len(sha256_hash) == 64
        assert len(sha512_hash) == 128
    
    def test_get_algorithm_info(self):
        """Test algorithm information retrieval"""
        engine = HashEngine(HashAlgorithm.SHA256)
        info = engine.get_algorithm_info()
        
        assert 'name' in info
        assert 'digest_size' in info
        assert 'security' in info
        assert info['name'] == 'SHA-256'
        assert info['digest_size'] == 256
    
    def test_compare_algorithms(self, temp_file):
        """Test algorithm comparison functionality"""
        results = HashEngine.compare_algorithms(temp_file)
        
        # Should have results for all algorithms
        assert 'MD5' in results
        assert 'SHA256' in results
        assert 'SHA512' in results
        
        # Each result should have hash and timing
        for algo_name, result in results.items():
            if 'error' not in result:
                assert 'hash' in result
                assert 'time_seconds' in result
                assert 'speed_mbps' in result
                assert result['time_seconds'] >= 0
    
    def test_convenience_functions(self, temp_file):
        """Test convenience functions for quick hash calculation"""
        md5 = calculate_md5(temp_file)
        sha256 = calculate_sha256(temp_file)
        sha512 = calculate_sha512(temp_file)
        
        assert len(md5) == 32
        assert len(sha256) == 64
        assert len(sha512) == 128


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
