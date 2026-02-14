"""
Hash Engine Module
Implements multiple cryptographic hash algorithms for file integrity checking

Security Note:
- MD5: Fast but vulnerable to collision attacks (CVE-2004-2761, CVE-2008-1567)
  Use only for non-security-critical applications or compatibility
- SHA-256: Industry standard, secure against known attacks, good balance
- SHA-512: Maximum security, slower but more resistant to future attacks

Performance Characteristics:
- MD5: ~400 MB/s (fastest, least secure)
- SHA-256: ~150 MB/s (recommended default)
- SHA-512: ~200 MB/s (most secure, good performance on 64-bit systems)
"""

import hashlib
import time
from pathlib import Path
from typing import Tuple, Optional
from enum import Enum


class HashAlgorithm(Enum):
    """Supported hash algorithms"""
    MD5 = "md5"
    SHA256 = "sha256"
    SHA512 = "sha512"
    
    @classmethod
    def from_string(cls, value: str) -> 'HashAlgorithm':
        """Convert string to HashAlgorithm enum"""
        value_upper = value.upper().replace('-', '')
        for algo in cls:
            if algo.name == value_upper:
                return algo
        raise ValueError(f"Unsupported algorithm: {value}")
    
    def get_display_name(self) -> str:
        """Get user-friendly display name"""
        return {
            HashAlgorithm.MD5: "MD5 (Fast, Less Secure)",
            HashAlgorithm.SHA256: "SHA-256 (Recommended)",
            HashAlgorithm.SHA512: "SHA-512 (Maximum Security)"
        }[self]


class HashEngine:
    """
    Thread-safe hash calculation engine with performance metrics
    """
    
    # Chunk size for reading large files (1MB chunks)
    CHUNK_SIZE = 1024 * 1024
    
    def __init__(self, algorithm: HashAlgorithm = HashAlgorithm.SHA256):
        """
        Initialize hash engine
        
        Args:
            algorithm: Hash algorithm to use (default: SHA-256)
        """
        self.algorithm = algorithm
        self._validate_algorithm()
    
    def _validate_algorithm(self):
        """Validate that the algorithm is supported"""
        if not isinstance(self.algorithm, HashAlgorithm):
            raise ValueError(f"Invalid algorithm type: {type(self.algorithm)}")
    
    def calculate_hash(self, file_path: Path) -> Tuple[str, float]:
        """
        Calculate hash of a file with performance timing
        
        Args:
            file_path: Path to the file to hash
            
        Returns:
            Tuple of (hash_string, calculation_time_seconds)
            
        Raises:
            FileNotFoundError: If file doesn't exist
            PermissionError: If file cannot be read
            IOError: If file reading fails
        """
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        if not file_path.is_file():
            raise ValueError(f"Path is not a file: {file_path}")
        
        start_time = time.perf_counter()
        
        try:
            # Create hash object based on algorithm
            hash_obj = self._create_hash_object()
            
            # Read file in chunks to handle large files efficiently
            with open(file_path, 'rb') as f:
                while chunk := f.read(self.CHUNK_SIZE):
                    hash_obj.update(chunk)
            
            hash_value = hash_obj.hexdigest()
            calculation_time = time.perf_counter() - start_time
            
            return hash_value, calculation_time
            
        except PermissionError:
            raise PermissionError(f"Permission denied reading file: {file_path}")
        except Exception as e:
            raise IOError(f"Error reading file {file_path}: {str(e)}")
    
    def _create_hash_object(self):
        """Create appropriate hash object based on algorithm"""
        if self.algorithm == HashAlgorithm.MD5:
            return hashlib.md5()
        elif self.algorithm == HashAlgorithm.SHA256:
            return hashlib.sha256()
        elif self.algorithm == HashAlgorithm.SHA512:
            return hashlib.sha512()
        else:
            raise ValueError(f"Unsupported algorithm: {self.algorithm}")
    
    def calculate_hash_quick(self, file_path: Path) -> str:
        """
        Calculate hash without timing (convenience method)
        
        Args:
            file_path: Path to the file to hash
            
        Returns:
            Hash string
        """
        hash_value, _ = self.calculate_hash(file_path)
        return hash_value
    
    def verify_hash(self, file_path: Path, expected_hash: str) -> bool:
        """
        Verify if file's hash matches expected hash
        
        Args:
            file_path: Path to the file to verify
            expected_hash: Expected hash value (hex string)
            
        Returns:
            True if hash matches, False otherwise
            
        Raises:
            FileNotFoundError, PermissionError, IOError: If file access fails
        """
        # Let exceptions propagate so caller knows why verification failed
        actual_hash = self.calculate_hash_quick(file_path)
        return actual_hash.lower() == expected_hash.lower()
    
    def get_algorithm_info(self) -> dict:
        """
        Get information about current algorithm
        
        Returns:
            Dictionary with algorithm details
        """
        info = {
            HashAlgorithm.MD5: {
                'name': 'MD5',
                'digest_size': 128,
                'security': 'Low - Vulnerable to collision attacks',
                'speed': 'Very Fast (~400 MB/s)',
                'use_case': 'Non-critical checksums, legacy compatibility',
                'cve_references': ['CVE-2004-2761', 'CVE-2008-1567']
            },
            HashAlgorithm.SHA256: {
                'name': 'SHA-256',
                'digest_size': 256,
                'security': 'High - Industry standard, no known attacks',
                'speed': 'Fast (~150 MB/s)',
                'use_case': 'Recommended for file integrity monitoring',
                'cve_references': []
            },
            HashAlgorithm.SHA512: {
                'name': 'SHA-512',
                'digest_size': 512,
                'security': 'Very High - Maximum security',
                'speed': 'Fast on 64-bit systems (~200 MB/s)',
                'use_case': 'Maximum security requirements',
                'cve_references': []
            }
        }
        
        return info.get(self.algorithm, {})
    
    @staticmethod
    def compare_algorithms(file_path: Path) -> dict:
        """
        Benchmark all algorithms on a file
        
        Args:
            file_path: Path to test file
            
        Returns:
            Dictionary with results for each algorithm
        """
        results = {}
        
        for algo in HashAlgorithm:
            engine = HashEngine(algo)
            try:
                hash_value, calc_time = engine.calculate_hash(file_path)
                file_size_mb = file_path.stat().st_size / (1024 * 1024)
                speed_mbps = file_size_mb / calc_time if calc_time > 0 else 0
                
                results[algo.name] = {
                    'hash': hash_value,
                    'time_seconds': round(calc_time, 4),
                    'speed_mbps': round(speed_mbps, 2),
                    'algorithm_info': engine.get_algorithm_info()
                }
            except Exception as e:
                results[algo.name] = {
                    'error': str(e)
                }
        
        return results


# Convenience functions for quick usage
def calculate_md5(file_path: Path) -> str:
    """Calculate MD5 hash of a file"""
    return HashEngine(HashAlgorithm.MD5).calculate_hash_quick(file_path)


def calculate_sha256(file_path: Path) -> str:
    """Calculate SHA-256 hash of a file"""
    return HashEngine(HashAlgorithm.SHA256).calculate_hash_quick(file_path)


def calculate_sha512(file_path: Path) -> str:
    """Calculate SHA-512 hash of a file"""
    return HashEngine(HashAlgorithm.SHA512).calculate_hash_quick(file_path)
