import argparse
import csv
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
import collections
import ipaddress

def invalid_timestamp(timestamp):
    try:
        datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
        return False
    except (ValueError, TypeError):
        return True

def invalid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return False
    except ValueError:
        return True

def invalid_status(status):
    if status == "success" or status == "failure":
        return False
    else:
        return True

def invalid_username(username):
    if not username or not username.strip():
        return True
    else:
        return False

def events(rule, start_time, current_time, username, ip, status, failure, row_inspect):
    if rule == 1: #multiple failure no success
        event = {
            "Rule" : "Repeated failures against one account",
            "IP Address" : ip,
            "Usernames and Failed Attempts" : {username: failure},
            "Start Time" : start_time,
            "End Time" : current_time,
            "Time Range Starting" : start_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "Time Range Ending" : current_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "Rows": row_inspect
        }
    if rule == 2: #failures across multiple account
        event = {
            "Rule" : "Failures across multiple account",
            "IP Address" : ip,
            "Usernames and Failed Attempts" : username,
            "Start Time" : start_time,
            "Endtime" : current_time,
            "Time Range Starting" : start_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "Time Range Ending" : current_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "Rows": row_inspect
        }
    if rule == 3: #success after repeated failures
        event = {
            "Rule" : "Success after repeated failures",
            "IP Address" : ip,
            "Usernames and Failed Attempts" : {username: failure},
            "Start Time" : start_time,
            "End Time" : current_time,
            "Time Range Starting" : start_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "Time Range Ending" : current_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "Rows": row_inspect
        }
    return event
# Some Variables

invalid_row = 0
Events = []
valid_attempts = 0
successful_attempts = 0
failed_attempts = 0
valid_rows = []
first_time = ""
i = 0

# Accepting the log file

parser = argparse.ArgumentParser()
parser.add_argument("file")
parser.add_argument("-t", "--time", type=int, default=5)
parser.add_argument("-a", "--attempt", type=int, default=5)

args = parser.parse_args()

# Opening the log file
with open(args.file, mode='r', encoding='utf-8', newline='') as log_file:
    sample = log_file.read(1024)
    dialect = csv.Sniffer().sniff(sample)
    log_file.seek(0)
    reader = csv.DictReader(log_file)
    rows = list(reader)

# Checking valid format

    required_columns = {"timestamp", "username", "ip_address", "status"}

    if not required_columns.issubset(reader.fieldnames or []):
        print("Required columns are missing.")
        exit()
# Validating the rows
    for row in rows:
        if invalid_timestamp(row.get("timestamp")):
            print("INVALID TIMESTAMP, LOG REMOVED: ", row)
            invalid_row += 1
        elif invalid_username(row.get("username")):
            print("EMPTY USERNAME, LOG REMOVED: ", row)
            invalid_row += 1
        elif invalid_ip(row.get("ip_address")):
            print("INVALID IP ADDRESS, LOG REMOVED: ", row)
            invalid_row += 1
        elif invalid_status(row.get("status")):
            print("INVALID STATUS, LOG REMOVED: ", row)
            invalid_row += 1
        else:
            valid_rows.append(row)

# Sorting the list

    sorted_rows = sorted(
        valid_rows,
        key=lambda row: datetime.fromisoformat(row.get("timestamp"))
    )

# General Information
    for row in sorted_rows:
        valid_attempts += 1
        if row.get("status") == "success":
            successful_attempts += 1
        else:
            failed_attempts += 1
    print(f"\nValid Login Attempts: {valid_attempts}")
    print(f"Successful Logins: {successful_attempts}")
    print(f"Failed Login Attempts: {failed_attempts}")
    print(f"Invalid Rows Skipped: {invalid_row}")

# Applying Conditions

    for row in sorted_rows:
        current_time = datetime.fromisoformat(row.get("timestamp"))
        time_window = timedelta(minutes=args.time)
        start_time = current_time - time_window
        user = row.get("username")
        ip = row.get("ip_address")
        status = row.get("status")
        failure = 0
        usernames ={}
        row_inspect = []
        for row_new in sorted_rows:
            if start_time <= datetime.fromisoformat(row_new.get("timestamp")) <= current_time and row_new.get("ip_address") == ip:
                if row_new.get("username") == user and row_new.get("status") == "failure":
                    failure += 1
                    row_inspect.append(row_new)
                    if failure == 1:
                        first_time = datetime.fromisoformat(row_new.get("timestamp"))
        if failure >= args.attempt and status == "failure":
            Events.append(events(1, first_time, current_time, user, ip, status, failure, row_inspect))
        elif failure >= args.attempt and status == "success":
            row_inspect.append(row)
            Events.append(events(3, first_time, current_time, user, ip, status, failure, row_inspect))
        row_inspect = []
        for row_new in sorted_rows:
            if start_time <= datetime.fromisoformat(row_new.get("timestamp")) <= current_time and row_new.get("ip_address") == ip and row_new.get("status") == "failure":
                usernames[row_new.get("username")] = usernames.get(row_new.get("username"), 0) + 1
                row_inspect.append(row_new)
        if len(usernames) >= args.attempt:
            Events.append(events(2, start_time, current_time, usernames, ip, status, 0, row_inspect))

for event in Events:
    i += 1
    x = 0
    print("\n\n================================")
    print(f"ALERT #{i}:{event.get("Rule")}")
    print("================================\n")
    print(f"IP Address:{event.get("IP Address")}")
    print("Username(s):")
    for key, value in event.get("Usernames and Failed Attempts").items():
        print(f"\t{key} | {value} Failed Attempts")
        x += value
    print(f"Total Failure Count:{x}")
    print(f"Time Range:{event.get("Time Range Starting")} - {event.get("Time Range Ending")}")
    print(f"Triggered at:{event.get("Time Range Ending")}\n")
    print("Matching Events:")
    print("---------------------------------")
    for row in event.get("Rows"):
        print(f"{row.get("timestamp")}\t{row.get("status")}\t{row.get("username")}")

if i == 0:
    print("No suspicious activity found with the current settings. Try a longer time window or a lower failure count threshold.")

print("\n\n=========================================\n")
print("LIMITATIONS")
print("\n==========================================\n")
print("These alerts highlight login activity worth reviewing.")
print("Shared networks and normal login mistakes can also trigger alerts.")
print("Activity below the configured thresholds may still be suspicious.\n")
