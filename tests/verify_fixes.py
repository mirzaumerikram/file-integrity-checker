import sys
import time
import json
import shutil
import threading
from pathlib import Path

# Add src to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root / "src"))

from core.baseline_manager import BaselineManager
from core.file_monitor import FileMonitor, EventType
from core.hash_engine import HashAlgorithm

def test_security_signing():
    print("\n--- Testing Security: Baseline Signing ---")
    test_dir = Path("test_data_security")
    if test_dir.exists():
        shutil.rmtree(test_dir)
    test_dir.mkdir()
    
    # Create some files
    (test_dir / "file1.txt").write_text("content1")
    
    # Create baseline
    bm = BaselineManager(test_dir / "baselines")
    baseline_file = bm.create_baseline(test_dir)
    print(f"Baseline created: {baseline_file}")
    
    # Check for signature
    with open(baseline_file, "r") as f:
        data = json.load(f)
    
    if "signature" not in data:
        print("FAIL: No signature found in baseline file")
        return False
    else:
        print("PASS: Signature found")
        
    # Test Tampering
    print("Testing tampering detection...")
    
    # Modify content without updating signature
    data["content"]["snapshots"]["file1.txt"]["hash"] = "tampered_hash"
    
    with open(baseline_file, "w") as f:
        json.dump(data, f)
        
    try:
        bm._load_baseline(baseline_file)
        print("FAIL: Loads tampered baseline without error")
        return False
    except ValueError as e:
        if "signature verification failed" in str(e):
            print("PASS: Tampering detected correctly")
        else:
            print(f"FAIL: Wrong error raised: {e}")
            return False
            
    return True

def test_monitor_path_logic():
    print("\n--- Testing Logic: Monitor Path Handling ---")
    test_dir = Path("test_data_logic")
    if test_dir.exists():
        shutil.rmtree(test_dir)
    test_dir.mkdir()
    
    # Create structure
    subdir = test_dir / "subdir"
    subdir.mkdir()
    target_file = subdir / "target.txt"
    target_file.write_text("original content")
    
    # Create baseline
    bm = BaselineManager(test_dir / "baselines")
    bm.create_baseline(test_dir)
    
    # Load baselines
    latest = bm.get_latest_baseline(test_dir)
    metadata, snapshots = bm._load_baseline(latest)
    baseline_hashes = {snap.path: snap.hash for snap in snapshots.values()}
    
    # Setup monitor
    events = []
    def callback(event):
        events.append(event)
        
    monitor = FileMonitor()
    monitor.start_monitoring(test_dir, baseline_hashes, callback)
    
    print("Monitoring started. Modifying file...")
    time.sleep(1) # Wait for startup
    
    # Modify file
    target_file.write_text("modified content")
    
    # Wait for event
    time.sleep(2)
    monitor.stop_monitoring()
    
    # Verify event
    found = False
    for e in events:
        if e.event_type == EventType.INTEGRITY_VIOLATION or (e.event_type == EventType.FILE_MODIFIED and e.old_hash):
            relative_path = "subdir/target.txt"  # Windows might use backslash, handled by pathlib
            # Check if old_hash was found (meaning path lookup worked)
            if e.old_hash is not None:
                print(f"PASS: Old hash found for {e.file_path}")
                found = True
            else:
                print(f"FAIL: Old hash is None for {e.file_path} (Path lookup failed)")
    
    if not found:
        print("FAIL: No modification event with history found")
        return False
        
    return True

if __name__ == "__main__":
    try:
        sec_result = test_security_signing()
        logic_result = test_monitor_path_logic()
        
        if sec_result and logic_result:
            print("\n✅ ALL TESTS PASSED")
            sys.exit(0)
        else:
            print("\n❌ SOME TESTS FAILED")
            sys.exit(1)
    except Exception as e:
        print(f"\n❌ EXCEPTION: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
