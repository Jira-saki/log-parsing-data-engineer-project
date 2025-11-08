import hashlib
from pathlib import Path

def anonymize_ip(ip: str, salt: str = "portfolio_project") -> str:
    """Hash IP address to anonymize it while keeping consistency."""
    hash_obj = hashlib.md5(f"{ip}{salt}".encode())
    hash_hex = hash_obj.hexdigest()
    # Convert hash to IP-like format (xxx.xxx.xxx.xxx)
    parts = [str(int(hash_hex[i:i+2], 16)) for i in range(0, 8, 2)]
    return '.'.join(parts)

def anonymize_log_line(line: str) -> str:
    """Anonymize a single log line."""
    parts = line.split()
    if len(parts) < 2:
        return line
    
    # Replace domain (first field)
    parts[0] = "example.com"
    
    # Anonymize IP (second field)
    parts[1] = anonymize_ip(parts[1])
    
    return ' '.join(parts)

def anonymize_log_file(input_file: Path, output_dir: Path):
    """Anonymize an entire log file."""
    output_file = output_dir / input_file.name.replace('f-kohaku.com', 'example.com')
    
    print(f"Anonymizing {input_file.name}...")
    
    with open(input_file, 'r') as infile, open(output_file, 'w') as outfile:
        for line in infile:
            anonymized_line = anonymize_log_line(line)
            outfile.write(anonymized_line)
    
    print(f"  → Saved to {output_file.name}")

def main():
    # Input and output directories
    input_dir = Path('f-kohaku-log')
    output_dir = Path('anonymized-logs')
    
    # Create output directory
    output_dir.mkdir(exist_ok=True)
    
    # Process all log files
    log_files = list(input_dir.glob('*.access_log_*'))
    
    if not log_files:
        print("No log files found!")
        return
    
    print(f"Found {len(log_files)} log files to anonymize\n")
    
    for log_file in log_files:
        anonymize_log_file(log_file, output_dir)
    
    print(f"\n✓ Done! Anonymized logs saved to '{output_dir}' directory")
    print("These files are safe to share publicly.")

if __name__ == "__main__":
    main()
