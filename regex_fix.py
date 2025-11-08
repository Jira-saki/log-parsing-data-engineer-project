# Updated regex pattern for your log format
import re

log_pattern = re.compile(
    r'(?P<domain>\S+)'                  # 1. Domain name
    r'\s(?P<ip>\S+)'                   # 2. IP Address
    r'\s\S+\s\S+\s'                   # 3. - - (we ignore these)
    r'\[(?P<timestamp>[^\]]+)\]'      # 4. Timestamp [dd/Mon/YYYY:HH:MM:SS +zzzz]
    r'\s\"(?P<request>[^\"]*)\"'    # 5. Request "METHOD /path HTTP/ver"
    r'\s(?P<status>\d{3})'             # 6. Status Code (e.g., 200, 404)
    r'\s(?P<size>\S+)'                # 7. Size (or '-' if no size)
    r'\s\"(?P<referrer>[^\"]*)\"'   # 8. Referrer URL
    r'\s\"(?P<user_agent>[^\"]*)\"' # 9. User Agent
    r'.*'
)

# Test with your sample line
test_line = 'www.f-kohaku.com 183.90.231.129 - - [03/Nov/2025:03:50:46 +0900] "POST /wp-cron.php?doing_wp_cron=1762109446.4271049499511718750000 HTTP/1.1" 200 0 "-" "HS9iYjIXUlNi"'

match = log_pattern.match(test_line)
if match:
    print("✅ Pattern matches!")
    print("Captured groups:", match.groupdict())
else:
    print("❌ Pattern doesn't match")