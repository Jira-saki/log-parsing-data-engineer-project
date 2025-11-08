import pandas as pd
import re
from pathlib import Path
import argparse # New library for command-line arguments

# CORRECTED regex pattern for your log format (includes domain name)
log_pattern = re.compile(
    r'(?P<domain>\S+)'                  # 1. Domain name (www.f-kohaku.com)
    r'\s(?P<ip>\S+)'                   # 2. IP Address
    r'\s\S+\s\S+\s'                   # 3. - - (we ignore these)
    r'\[(?P<timestamp>[^\]]+)\]'      # 4. Timestamp [dd/Mon/YYYY:HH:MM:SS +zzzz]
    r'\s\"(?P<request>[^\"]*)\"'      # 5. Request "METHOD /path HTTP/ver"
    r'\s(?P<status>\d{3})'             # 6. Status Code (e.g., 200, 404)
    r'\s(?P<size>\S+)'                # 7. Size (or '-' if no size)
    r'\s\"(?P<referrer>[^\"]*)\"'     # 8. Referrer URL
    r'\s\"(?P<user_agent>[^\"]*)\"'   # 9. User Agent
    r'.*'
)

def parse_log_file(filepath: Path) -> pd.DataFrame:
    """
    Parses a single log file and returns a cleaned DataFrame.
    This function contains our logic from the notebook (Steps 4, 5, 6).
    """    
    parsed_data = []
    with open(filepath, 'r') as f:
        for line in f:
            match = log_pattern.match(line)
            if match:
                parsed_data.append(match.groupdict())
    
    if not parsed_data:
        #Return an empty Dataframe if file was empty
        return pd.DataFrame(parsed_data)
    
    df = pd.DataFrame(parsed_data)

    #--- clean up data types (Transform) ---
    df['timestamp'] = pd.to_datetime(df['timestamp'], format='%d/%b/%Y:%H:%M:%S %z', utc=True)
    df['status'] = df['status'].astype(int)
    df['size'] = df['size'].replace('-', '0').astype(int)

    return df

def extract_request_details(df: pd.DataFrame) -> pd.DataFrame:
    """
    Splits the 'request' column (e.g., "GET /page HTTP/1.1")
    into new 'method', 'path', and 'protocol' columns.
    This is a new, powerful "Transform" step!
    """
    # .str.split() is a powerful pandas function.
    # expand=True turns the list of 3 items into 3 new columns.
    df[['method', 'path', 'protocol']] = df['request'].str.split(' ', n=2, expand=True)
    return df

def load_all_logs(log_directory: str) -> pd.DataFrame:
    """Convert the log directory string to a Path object for file system operations."""
    log_dir = Path(log_directory)
    if not log_dir.is_dir():
        print(f"Error: Directory not found at {log_dir}")
        return pd.DataFrame()

    all_dfs = []
    log_files = list(log_dir.glob('*.access_log_*'))
    print(f"Found {len(log_files)} log files to parse..")

    for log_file in log_files:
        print(f"...parsing {log_file.name}")
        df = parse_log_file(log_file)
        if not df.empty:
            all_dfs.append(df)

    if not all_dfs:
        print("No data was parsed.")
        return pd.DataFrame()

    # Concatenate each Dataframes into one
    full_df = pd.concat(all_dfs, ignore_index=True)
    print(f"Successfully combined all logs. Total records: {len(full_df)}")

    return full_df
# --- Analysis Functions (The Report) -----
def find_top_ips(df: pd.DataFrame, top_n: int = 10):
    """Prints the top N most frequent IPs."""
    print(f"\n--- Top {top_n} Most frequent IPs ---")
    top_ips = df['ip'].value_counts().head(top_n)
    print(top_ips)
    print("-------------------------------")

def find_failed_logins(df: pd.DataFrame, top_n: int = 10):
    """
    Finds IPs that tried to log in (POST /wp-login.php)
    This is our "Brute Force" detector.
    """
    print(f"\n--- Top {top_n} Brute Force Attempts (wp-login.php) ---")

    # Filter for POST requests to wp-login.php
    login_attempts = df[
        (df['method'] == 'POST') & 
        (df['path'] == '/wp-login.php')
    ]
    if login_attempts.empty:
        print("No wp-login.php POST requests found.")
        return
    # Group by IP and count attempts
    top_attackers = login_attempts['ip'].value_counts().head(top_n)
    print(top_attackers)
    print("--------------------------------")

def find_404_scanners(df: pd.DataFrame, top_n: int = 10):
    """
    Finds IPs that generated the most 404 "Not Found" errors.
    This is our "Vulnerability Scanner" detector.
    """
    print(f"\n--- Top {top_n} 404 Scanners ---")

    # Filter for 404 status codes
    scanners = df[df['status'] == 404]

    top_scanners = scanners['ip'].value_counts().head(top_n)
    print(top_scanners)
    print("---------------------------------")


# --- The "main" function that runs our script ---
# This "if __name__ == '__main__':" block is standard
# Python. It means "run this code if the file is executed as a script."

if __name__ == "__main__":
    # 1. Set up the command-line argument parser
    parser = argparse.ArgumentParser(description="Analyze web server access logs.")

    # Add one argument: 'log_dir'
    # This is the path to our 'f-kohaku-log' folder
    parser.add_argument('log_dir', type=str, help="The directory containing the log files.")
    args = parser.parse_args()
    print(f"Starting analysis of logs in: {args.log_dir}")

    # 2. Load and parse all logs
    main_df = load_all_logs(args.log_dir)
    
    if main_df.empty:
        print("Exiting. No data to analyze.")
    else:
        # 3. Transform: Add request details (method, path)
        main_df = extract_request_details(main_df)

        # 4. Run our reports!
        find_top_ips(main_df, top_n=10)
        find_failed_logins(main_df, top_n=10)
        find_404_scanners(main_df, top_n=10)
        
        print("\nAnalysis complete.")