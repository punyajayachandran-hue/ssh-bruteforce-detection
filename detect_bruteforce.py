import re
from collections import defaultdict
from datetime import datetime

# Log file name
log_file = "/home/kali/Desktop/ssh_logs/real_attack.log"

# Dictionary to store failed attempts per IP
failed_attempts = defaultdict(int)
first_attempt_time = {}
last_attempt_time = {}
successful_login = False
success_ip = None
success_time = None

# Regex patterns
failed_pattern = re.compile(r'(\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (\w+) from ([\d\.]+)')
invalid_pattern = re.compile(r'(\w+\s+\d+\s+\d+:\d+:\d+).*Invalid user (\w+) from ([\d\.]+)')
success_pattern = re.compile(r'(\w+\s+\d+\s+\d+:\d+:\d+).*Accepted password for (\w+) from ([\d\.]+)')

with open(log_file, "r") as file:
    for line in file:

        failed_match = failed_pattern.search(line)
        invalid_match = invalid_pattern.search(line)
        success_match = success_pattern.search(line)

        # Failed password attempts
        if failed_match:
            timestamp, user, ip = failed_match.groups()
            failed_attempts[ip] += 1

            if ip not in first_attempt_time:
                first_attempt_time[ip] = timestamp
            last_attempt_time[ip] = timestamp

        # Invalid user attempts (also brute force indicator)
        if invalid_match:
            timestamp, user, ip = invalid_match.groups()
            failed_attempts[ip] += 1

            if ip not in first_attempt_time:
                first_attempt_time[ip] = timestamp
            last_attempt_time[ip] = timestamp

        # Successful login detection
        if success_match:
            timestamp, user, ip = success_match.groups()
            successful_login = True
            success_ip = ip
            success_time = timestamp

# Determine most suspicious IP
if failed_attempts:
    attacker_ip = max(failed_attempts, key=failed_attempts.get)
    attempts = failed_attempts[attacker_ip]
    start_time = first_attempt_time[attacker_ip]
    end_time = last_attempt_time[attacker_ip]

    # Determine brute force type
    if attempts > 20:
        brute_force_type = "Automated High-Volume Brute Force"
    elif attempts > 5:
        brute_force_type = "Moderate Brute Force Attack"
    else:
        brute_force_type = "Low-Intensity Login Attack"

    print("\n===== Suspicious Activity Report =====\n")
    print(f"Attacker IP: {attacker_ip}")
    print(f"Number of Attempts: {attempts}")
    print(f"Time Range: {start_time} to {end_time}")
    print(f"Type of Brute Force: {brute_force_type}")

    if successful_login:
        print("\nSuccessful Login Detected!")
        print(f"Success IP: {success_ip}")
        print(f"Success Time: {success_time}")
    else:
        print("\nNo Successful Login Detected.")

else:
    print("No suspicious activity detected.")
