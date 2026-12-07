import pandas as pd
from typing import Dict

def generate_threat_vector(file_path: str) -> Dict[str, int]:
    """
    Reads a CSV file of threat logs and generates a threat vector.

    Args:
        file_path (str): The path to the CSV file.

    Returns:
        Dict[str, int]: A dictionary representing the threat vector,
                         where keys are IoCs (IP addresses) and values are
                         their occurrence counts.
    """
    try:
        df = pd.read_csv(file_path)
        # For now, we only consider 'ip' as an indicator.
        # This can be expanded to include other IoCs like domains, hashes, etc.
        if "ip" in df.columns:
            ip_counts = df["ip"].value_counts()
            return ip_counts.to_dict()
        else:
            return {}
    except FileNotFoundError:
        print(f"Error: File not found at {file_path}")
        return {}
    except pd.errors.EmptyDataError:
        # This occurs if the CSV file is empty
        return {}

def main():
    """Main function to demonstrate threat vector generation."""
    # The path is relative to the project root where this will be executed from.
    # To run this script directly, you might need to adjust the path.
    # When running from the project root, the path would be 'data/org1_logs.csv'.
    # For now, let's assume it's being run from the 'organization' directory.
    file_path = "data/org1_logs.csv"
    threat_vector = generate_threat_vector(file_path)
    
    print("Threat Vector:")
    print(threat_vector)

if __name__ == "__main__":
    main()
