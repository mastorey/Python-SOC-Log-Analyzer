def read_file_contents(filename):
    """
    Reads the contents of a specified file (txt or log) and returns them as a string.

    Args:
        filename (str): The path to the file.

    Returns:
        str: The contents of the file, or an error message if the file cannot be read.
    """

    if not filename.lower().endswith(('.txt', '.log')):
        return f"Error: Unsupported file type for {filename}. Only .txt and .log files are supported."
    try:
        with open(filename, 'r', encoding='utf-8') as file:
            content = file.read()  # Read the entire file content into a single string
        return content
    except FileNotFoundError:
        return f"Error: The file '{filename}' was not found."
    except IOError as e:
        return f"Error reading file '{filename}': {e}"
    

def parse_firewall_log(line):
    """
    PURPOSE:
        Converts ONE raw firewall log line into structured data (dictionary).

    WHY THIS EXISTS:
        Raw logs are just text → hard to analyze.
        This function extracts meaningful fields so we can:
            - count events
            - detect suspicious behavior
            - analyze traffic patterns

    INPUT:
        line (str): One line from firewall log

    OUTPUT:
        dict: Parsed firewall event OR None if line is not valid
    """

    # Remove extra whitespace and split into fields
    # Assumes space-delimited fields
    parts = line.strip().split()

    # Skip empty lines or comment/header lines
    if not parts or parts[0].startswith("#"):
            return None

    # Need at least the first 9 fields
    if len(parts) >= 9:
            return {
            "timestamp": f"{parts[0]} {parts[1]}",
            "action": parts[2],
            "proto": parts[3],
            "src_ip": parts[4],
            "dst_ip": parts[5],
            "src_port": parts[6],
            "dst_port": parts[7],
            "size": parts[8]
        }

    return None




def detect_suspicious_activities(firewall_events):
    drop_data = {}

    for event in firewall_events:
        if event["action"] == "DROP":
            src_ip = event["src_ip"]
            dst_port = event["dst_port"]

            # If IP not seen before, initialize structure
            if src_ip not in drop_data:
                drop_data[src_ip] = {
                    "count": 0,
                    "ports": {}
                }

            # Increment drop count
            drop_data[src_ip]["count"] += 1

            # Track ports

            # If the port already exists → increase count
            if dst_port in drop_data[src_ip]["ports"]:
                drop_data[src_ip]["ports"][dst_port] += 1
            else:
                drop_data[src_ip]["ports"][dst_port] = 1 # If first time seeing this port → start count at 1

    return drop_data


def group_windows_logs(lines):
    """
    Group Windows-style log lines into blocks separated by blank lines.

    Args:
        lines (iterable[str]): An iterable of log lines (for example from
            `file.readlines()` or any iterator yielding strings).

    Returns:
        list[str]: A list of blocks where each block is a single string made
            by joining consecutive non-blank lines with a single ``\n``.

    Notes:
        - Any line that is empty or contains only whitespace is treated as a
          separator between blocks.
        - Trailing newline characters are stripped from each line using
          ``rstrip()`` so blocks don't contain extra trailing newlines.
        - Multiple consecutive blank lines do not create empty blocks.
    """

    blocks = [] # List to hold the final blocks of text
    current_block = [] # Temporary list to accumulate lines for the current block

    for line in lines:
        clean_line = line.strip() # Remove leading/trailing whitespace to check for blank lines

        if clean_line.startswith("Audit Success") or clean_line.startswith("Audit Failure"):
            if current_block:
                blocks.append("\n".join(current_block))
                current_block = [] # Reset current block for the next entry

            current_block.append(line.rstrip()) # Start a new block with the current line
        else:
            if current_block:
                current_block.append(line.rstrip()) # Continue adding lines to the current block

    if current_block:
        blocks.append("\n".join(current_block))
    return blocks

def extract_event_id(block): 
    """
    Extracts the Event ID from a block of Windows log text.

    Args:
        block (str): A block of text representing a single Windows log entry.
    """           
    lines = block.splitlines() # Split the block into individual lines for processing

    if not lines: # If there are no lines in the block, we cannot extract an Event ID, so we return None
        return None

    header_line = lines[0] # The first line of the block is expected to contain the Event ID and other metadata. We will parse this line to find the Event ID.
    parts = header_line.split() # Split the header line into parts based on whitespace. The Event ID is typically located at a specific position in this line, so we will check if there are enough parts to access it.

    if len(parts) > 6: # We check if there are more than 6 parts in the header line because the Event ID is expected to be at index 6 (the 7th part). If there are not enough parts, it means the log entry is malformed or does not contain an Event ID, and we will return None.
        return parts[6]

    return None

def extract_4625(block):
    """
    Extracts details from a block of Windows log text specifically for Event ID 4625 (Failed Logon).

    Args:
        block (str): A block of text representing a single Windows log entry.

    Returns:
        dict: A dictionary containing extracted details such as username, domain, and source IP address, or None if the Event ID is not 4625.
    """
    event_id = extract_event_id(block)

    if event_id != "4625":
        return None

    details = {}
    lines = block.splitlines()
    current_section = ""

    for line in lines:
        clean_line = line.strip()

        if clean_line == "Subject:":
            current_section = "subject"
        elif clean_line == "Account For Which Logon Failed:":
            current_section = "failed_account"
        elif clean_line == "Failure Information:":
            current_section = "failure_info"
        

        elif current_section == "subject":
            if "Security ID:" in clean_line:
                details["security_id"] = clean_line.split("Security ID:")[1].strip()
            elif "Account Name:" in clean_line:
                details["username"] = clean_line.split("Account Name:")[1].strip()
            elif "Account Domain:" in clean_line:
                details["domain"] = clean_line.split("Account Domain:")[1].strip()
        
        if "Logon Type:" in clean_line:
            details["logon_type"] = clean_line.split("Logon Type:")[1].strip()

        elif current_section == "failure_info":
            if "Failure Reason:" in clean_line:
                details["failure_reason"] = clean_line.split("Failure Reason:")[1].strip()
    return details


def main():
    firewall_events = []
    with open("logs/firewall.log", "r", encoding="utf-8") as file:
        for line in file:
            parsed = parse_firewall_log(line)
        
            if parsed:
               firewall_events.append(parsed) #Store parsed events in a list

    #Print summary
    print("Total parsed lines:", len(firewall_events))
    
    #Print Sample records
    print("\nSample parsed records:")
    for event in firewall_events[:3]:
        print(event)

    # Firewall summary counts
    allow_count = 0
    drop_count = 0

    for event in firewall_events:
        if event["action"] == "ALLOW": #"action" because its defined action as part[2] in the parse_firewall_log function
            allow_count += 1
        elif event["action"] == "DROP":
            drop_count += 1

    print("\nFirewall Summary:")
    print("-----------------")
    print("Allowed connections:", allow_count)
    print("Dropped connections:", drop_count)

    src_ip_counts = {} # Dictionary to count occurrences of each source IP address

    for event in firewall_events:
        src_ip = event["src_ip"]

        if src_ip in src_ip_counts:
            src_ip_counts[src_ip] += 1
        else:
            src_ip_counts[src_ip] = 1

    sorted_src_ips = sorted(src_ip_counts.items(), key=lambda x: x[1], reverse=True)

    print("\nTop Source IPs:")
    print("-----------------")
    for ip, count in sorted_src_ips:
        print(ip, "→", count)

    
    dest_ports_counts = {} # Dictionary to count occurrences of each destination port
    for event in firewall_events:
        dst_port = event["dst_port"]

        if dst_port in dest_ports_counts:
            dest_ports_counts[dst_port] += 1
        else:
            dest_ports_counts[dst_port] = 1

    sorted_dest_ports = sorted(dest_ports_counts.items(), key=lambda x: x[1], reverse=True)

    print("\nTop Destination Ports:")
    print("-----------------")
    for port, count in sorted_dest_ports:
        print(port, "→", count)
    
    suspicious = detect_suspicious_activities(firewall_events)

    print("\nSuspicious Activity:")
    print("---------------------")

    for ip, data in suspicious.items():
        if data["count"] >= 3:
            print(f"{ip} → {data['count']} drops")

            print("   Targeted Ports:")

            sorted_ports = sorted(data["ports"].items(), key=lambda x: x[1], reverse=True)

            for port, count in sorted_ports:
                print(f"      {port} → {count}")


# Process Windows logs
    with open("logs/securitylogs.txt", "r", encoding="utf-8") as file: # Open the Windows log file for reading. We use "r" mode to read the file and specify UTF-8 encoding to ensure proper handling of characters.
        lines = file.readlines() # Read all lines from the file into a list called "lines". Each element in this list is a string representing one line from the log file, including the newline character at the end of each line.

    blocks = group_windows_logs(lines)

    print("\nTotal blocks:", len(blocks))

    print("\nSample block:")
    print(blocks[0])


    windows_events = [] # List to hold structured Windows event data extracted from the log blocks

    for block in blocks:
        event_id = extract_event_id(block) # For each block of Windows log text, we call the extract_event_id function to attempt to extract the Event ID. If an Event ID is successfully extracted (i.e., it is not None), we create a dictionary with the key "event_id" and the extracted Event ID as its value, and we append this dictionary to the windows_events list. This way, we are building a structured representation of the Windows events based on the raw log data.

        if event_id:
            windows_events.append({ # We only add the event to our list if we successfully extracted an Event ID. This helps us filter out any blocks that do not contain valid Event IDs, ensuring that our final list of Windows events contains only entries with identifiable Event IDs.
            "event_id": event_id
        })
    print("\nTotal Windows events:", len(windows_events))

    print("\nSample Windows events:")
    for event in windows_events[:8]: # We print the first 8 entries in the windows_events list to verify that we have successfully extracted Event IDs and structured our Windows event data correctly. This sample output allows us to check the format and content of the extracted events before proceeding with any further analysis or processing.
        print(event)
    
    # Count occurrences of each Event ID in the windows_events list.
    event_id_counts = {} # Dictionary to count occurrences of each event ID
    for event in windows_events:
        event_id = event["event_id"]

        if event_id in event_id_counts:
            event_id_counts[event_id] += 1
        else:
            event_id_counts[event_id] = 1

    sorted_event_ids = sorted(event_id_counts.items(), key=lambda x: x[1], reverse=True)

    print("\nTop Event IDs:")
    print("-----------------")
    for event_id, count in sorted_event_ids:
        print(event_id, "→", count)

    failed_logons = []

    for block in blocks:
        event_id = extract_4625(block) # We call the extract_4625 function for each block of Windows log text to check if it contains an Event ID of 4625 (Failed Logon). If the function returns a dictionary of details (indicating that the block is indeed a failed logon event), we append this dictionary to the failed_logons list. This allows us to specifically collect and analyze all failed logon events from the Windows logs.

        if event_id:
            failed_logons.append(event_id)

    print("\nFailed Logons:")
    print("-----------------")
    print("\nTotal Failed Logons (4625):", len(failed_logons))
    print("\nSample Failed Logons:")
    for event in failed_logons:
        print(event)
    
    username_counts = {}

    for event in failed_logons:
        username = event["username"]

        if username in username_counts:
            username_counts[username] += 1
        else:
            username_counts[username] = 1

    sorted_usernames = sorted(username_counts.items(), key=lambda x: x[1], reverse=True)

    print("\nFrequent Usernames in Failed Logons:")
    print("------------------------------------")
    for username, count in sorted_usernames:
        print(username, "→", count)

    logon_type_counts = {}

    for event in failed_logons:
        logon_type = event.get("logon_type", "Unknown")

        if logon_type in logon_type_counts:
            logon_type_counts[logon_type] += 1
        else:
            logon_type_counts[logon_type] = 1
    sorted_logon_types = sorted(logon_type_counts.items(), key=lambda x: x[1], reverse=True)
    print("\nFrequent Logon Types in Failed Logons:")
    print("------------------------------------")
    
    for logon_type, count in sorted_logon_types:
        print(logon_type, "→", count)
    
    failure_reason_counts = {}

    for event in failed_logons:
        reason = event.get("failure_reason", "Unknown")

        if reason in failure_reason_counts:
            failure_reason_counts[reason] += 1
        else:
            failure_reason_counts[reason] = 1
    sorted_failure_reasons = sorted(failure_reason_counts.items(), key=lambda x: x[1], reverse=True)

    print("\nFrequent Failure Reasons:")
    print("------------------------")
    for reason, count in sorted_failure_reasons:
        print(reason, "→", count)
    
    
if __name__ == "__main__":
    main()
