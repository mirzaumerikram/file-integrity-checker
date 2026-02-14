from pathlib import Path
import os

def test_path_relativity():
    # Simulate User path (lowercase drive)
    user_input = "c:/Users/mzees/OneDrive/Desktop/File Integrity Checker/TestZone"
    user_path = Path(user_input)
    
    # Simulate System path (uppercase drive, via resolve)
    resolved_path = user_path.resolve()
    
    print(f"User Path: {user_path}")
    print(f"Resolved: {resolved_path}")
    
    # Create a file path that comes from Watchdog (likely uppercase/Resolved)
    event_path_str = str(resolved_path) + "\\data.txt"
    event_path = Path(event_path_str)
    
    print(f"Event Path: {event_path}")
    
    print("\n--- Trying relative_to (User acts as Monitored Folder) ---")
    try:
        # If we didn't resolve monitored folder in MainWindow
        rel = event_path.relative_to(user_path)
        print(f"Success: {rel}")
    except ValueError as e:
        print(f"Failed: {e}")

    print("\n--- Trying relative_to (Resolved acts as Monitored Folder) ---")
    try:
        # In FileMonitor we use resolved path
        rel = event_path.relative_to(resolved_path)
        print(f"Success: {rel}")
    except ValueError as e:
        print(f"Failed: {e}")

    print("\n--- Trying Cross Syntax ---")
    try:
        # Simulate mismatch: event matches resolved (C:), monitored is user (c:)
        # But wait, FileMonitor resolves the monitored folder!
        # So FileMonitor uses Resolved.
        pass
    except ValueError:
        pass

if __name__ == "__main__":
    test_path_relativity()
