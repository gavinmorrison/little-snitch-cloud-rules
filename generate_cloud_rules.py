#!/usr/bin/env python3
"""
Little Snitch Cloud Rules Generator
-----------------------------------
This script fetches cloud service provider endpoint data and generates
a .lsrules rule file formatted for Little Snitch on macOS.

https://help.obdev.at/littlesnitch4/lsc-rule-group-subscriptions

GitHub Repository: https://github.com/gavinmorrison/little-snitch-cloud-rules
Author: Gavin Morrison
License: MIT
Requires: Python 3.12+, requests

Disclaimer:
This project is NOT affiliated with Objective Development or Little Snitch.
Users are responsible for verifying and applying the generated rules manually.
"""

import json
import requests
import uuid
import os
import logging
from typing import Any, Dict, List

# Configure logging for better observability in production
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# Configuration settings
ADD_PORT_RULES = True # Add rules for specific TCP/UDP ports
FORCE_QUIC_OVERRIDE = True # Always add UDP port 443 rule where TCP 443 is present (Microsoft documentation does not always include QUIC)
# UPDATE 2025-04-05: This may no longer be necessary as Microsoft has updated their documentation to include UDP/QUIC rules.
OUTPUT_DIR = "rules" # Output directory for generated .lsrules files
BASE_MS_API_URL = "https://endpoints.office.com/endpoints/worldwide" # Microsoft API URL

# Ensure the output directory exists
os.makedirs(OUTPUT_DIR, exist_ok=True)

# 🧪 Experimental feature to handle non-standard wildcard domains
# Format: {"original-domain": "normalised-domain"}
URL_OVERRIDES = {
    "*cdn.onenote.net": "*.onenote.net"
}

def fetch_microsoft_endpoints(timeout: int = 10) -> Dict[str, Any]:
    """
    Fetch the latest Microsoft endpoint data from the API with a unique client request id.

    Args:
        timeout (int): Timeout in seconds for the API request.

    Returns:
        The JSON data returned by the API.

    Raises:
        requests.exceptions.RequestException: If the HTTP request fails.
        ValueError: If the response cannot be parsed as JSON.
    """
    client_request_id = uuid.uuid4()  # Generate a unique ID for each request
    api_url = f"{BASE_MS_API_URL}?clientrequestid={client_request_id}"
    logging.info("Sending request to Microsoft API...")

    try:
        response = requests.get(api_url, timeout=timeout)
        response.raise_for_status()  # Raises HTTPError for bad responses
    except requests.exceptions.RequestException as e:
        logging.error("Request to Microsoft API failed.")
        raise e

    try:
        data = response.json()
    except ValueError as e:
        logging.error("Response content is not valid JSON.")
        raise e

    logging.info("Successfully fetched Microsoft endpoint data.")
    return data

def build_notes(service: Dict[str, Any]) -> str:
    """
    Build a notes string from the service metadata, excluding hosts and IPs.
    """
    notes_parts = [
        f"id: {service['id']}" if "id" in service else None,
        f"serviceArea: {service['serviceArea']}" if "serviceArea" in service else None,
        f"serviceAreaDisplayName: {service['serviceAreaDisplayName']}" if "serviceAreaDisplayName" in service else None,
        f"urls: {service['urls']}" if "urls" in service and service["urls"] else None,
        f"ips: {service['ips']}" if "ips" in service and service["ips"] else None,
        f"tcpPorts: {service['tcpPorts']}" if "tcpPorts" in service and service["tcpPorts"] else None,
        f"udpPorts: {service['udpPorts']}" if "udpPorts" in service and service["udpPorts"] else None,
        f"category: {service['category']}" if "category" in service else None,
        f"expressRoute: {service['expressRoute']}" if "expressRoute" in service else None,
        f"required: {service['required']}" if "required" in service else None,
        f"notes: {service['notes']}" if "notes" in service and service["notes"] else None,
    ]

    return "\n".join(filter(None, notes_parts))

def create_rule(service, key, value, notes, protocol=None, ports=None):
    """
    Create a rule dictionary with optional protocol and ports.
    """
    rule = {
        "action": "allow",
        "process": "ANY",
        key: value,
        "notes": notes
    }
    if protocol and ports:
        rule.update({"protocol": protocol, "ports": ports.strip()})
    return rule

def extract_rules(endpoints: Any) -> List[Dict[str, Any]]:
    """
    Extract relevant rules for outbound client traffic from endpoint data,
    appending detailed metadata in the "notes" field.

    Args:
        endpoints: The endpoint data from the API.

    Returns:
        A list of dictionaries, each representing a rule.
    """
    logging.info("Extracting rules from endpoint data...")
    rules = []

    if not isinstance(endpoints, list):
        logging.warning("Endpoint data is not a list. Attempting to extract rules from dictionary values.")
        endpoints = endpoints.get("values", [])

    for service in endpoints:
        notes = build_notes(service)

        for url in service.get("urls", []):
            # Apply URL overrides, if any
            new_url = URL_OVERRIDES.get(url)
            if new_url is not None:
                logging.info(f"URL override applied: {url} -> {new_url}")
                url = new_url
            
            if "*" in url:
                # Valid wildcard: must start with "*." and only contain one "*" character.
                if url.startswith("*.") and url.count("*") == 1:
                    key = "remote-domains"
                    value = [url[2:]]  # Remove the "*." part.
                else:
                    # 🚨 Warning: Non-standard wildcard found, so we skip this rule.
                    logging.warning(f"🚨 Non-standard wildcard domain encountered: {url}. This rule will be skipped.")
                    continue
            else:
                key = "remote-hosts"
                value = [url]

            if ADD_PORT_RULES:
                if service.get("tcpPorts"):
                    rules.append(create_rule(service, key, value, notes, protocol="tcp", ports=service["tcpPorts"]))
                    # Add UDP 443 rule if FORCE_QUIC_OVERRIDE is true and TCP 443 is present
                    if FORCE_QUIC_OVERRIDE and "443" in service["tcpPorts"].split(",") and "443" not in service.get("udpPorts", "").split(","):
                        rules.append(create_rule(service, key, value, notes, protocol="udp", ports="443"))
                if service.get("udpPorts"):
                    rules.append(create_rule(service, key, value, notes, protocol="udp", ports=service["udpPorts"]))
                if not service.get("tcpPorts") and not service.get("udpPorts"):
                    rules.append(create_rule(service, key, value, notes))
            else:
                rules.append(create_rule(service, key, value, notes))

        for ip in service.get("ips", []):
            if ADD_PORT_RULES:
                if service.get("tcpPorts"):
                    rules.append(create_rule(service, "remote-addresses", [ip], notes, protocol="tcp", ports=service["tcpPorts"]))
                    # Add UDP 443 rule if FORCE_QUIC_OVERRIDE is true and TCP 443 is present
                    if FORCE_QUIC_OVERRIDE and "443" in service["tcpPorts"].split(",") and "443" not in service.get("udpPorts", "").split(","):
                        rules.append(create_rule(service, "remote-addresses", [ip], notes, protocol="udp", ports="443"))
                if service.get("udpPorts"):
                    rules.append(create_rule(service, "remote-addresses", [ip], notes, protocol="udp", ports=service["udpPorts"]))
                if not service.get("tcpPorts") and not service.get("udpPorts"):
                    rules.append(create_rule(service, "remote-addresses", [ip], notes))
            else:
                rules.append(create_rule(service, "remote-addresses", [ip], notes))

    logging.info("Rules extraction complete.")
    return rules

def generate_ov_file(rules: List[Dict[str, Any]], provider: str = "microsoft") -> None:
    """
    Generate the Little Snitch .lsrules rule file and save it in the rules/ directory.

    Args:
        rules: A list of rules to be written into the file.
        provider: The cloud provider name (used for naming the file).

    Raises:
        IOError: If writing to the file fails.
    """
    logging.info(f"Generating .lsrules rule file for {provider}...")

    filename = f"cloud_rules_{provider}.lsrules"
    file_path = os.path.join(OUTPUT_DIR, filename)

    subscription = {
        "name": f"{provider.capitalize()} Cloud Access",
        "description": f"Allows outbound traffic to {provider.capitalize()} Cloud services.",
        "author": "Automated Script",
        "rules": rules
    }

    try:
        with open(file_path, "w") as file:
            json.dump(subscription, file, indent=4)
    except IOError as e:
        logging.error(f"Failed to write the rule file for {provider}.")
        raise e

    logging.info(f"Little Snitch rule file generated: {file_path}")

TARGET_TYPES = {
    "remote-hosts": "Host",
    "remote-domains": "Wildcard domain",
    "remote-addresses": "Address",
}

def generate_markdown_summary(rules: List[Dict[str, Any]], provider: str = "microsoft") -> None:
    """
    Write a human-readable Markdown summary of the rules next to the .lsrules file.

    Rules are grouped by service, category, and target, so the TCP and UDP rules for
    one target share a row. The output is deterministic (no timestamps), so it only
    changes when the rules do.

    Args:
        rules: The rules written to the .lsrules file.
        provider: The cloud provider name (used for naming the file).

    Raises:
        IOError: If writing to the file fails.
    """
    # dicts preserve insertion order, so rows keep the order of the source data
    rows: Dict[tuple, Dict[str, set]] = {}
    for rule in rules:
        meta = dict(line.split(": ", 1) for line in rule.get("notes", "").splitlines() if ": " in line)
        key_name = next(k for k in TARGET_TYPES if k in rule)
        row_key = (
            meta.get("serviceAreaDisplayName", ""),
            meta.get("category", ""),
            TARGET_TYPES[key_name],
            # remote-domains rules came from '*.example.com' entries, so show them as written
            f"*.{rule[key_name][0]}" if key_name == "remote-domains" else rule[key_name][0],
        )
        # Merge ports per protocol, as separate source entries can cover the same target
        protocols = rows.setdefault(row_key, {})
        if "protocol" in rule:
            protocols.setdefault(rule["protocol"].upper(), set()).update(p.strip() for p in rule["ports"].split(","))

    def cell(text: str) -> str:
        return text.replace("|", "\\|")

    def format_ports(protocols: Dict[str, set]) -> str:
        if not protocols:
            return "Any"
        # Numeric order by (first) port number, so '443' sorts before '19302-19309'
        return "; ".join(
            f"{protocol} {', '.join(sorted(ports, key=lambda p: int(p.split('-')[0])))}"
            for protocol, ports in sorted(protocols.items())
        )

    header = ["Service", "Category", "Type", "Target", "Ports"]
    body = [
        [cell(service), cell(category), target_type, f"`{cell(target)}`", cell(format_ports(protocols))]
        for (service, category, target_type, target), protocols in rows.items()
    ]
    # Pad every cell to its column's widest entry so the raw Markdown lines up
    widths = [max(len(row[i]) for row in [header] + body) for i in range(len(header))]

    def table_row(cells: List[str]) -> str:
        return "| " + " | ".join(text.ljust(width) for text, width in zip(cells, widths)) + " |"

    lines = [
        f"# {provider.capitalize()} Cloud Access",
        "",
        f"Human-readable summary of `cloud_rules_{provider}.lsrules`. Generated automatically; do not edit.",
        "",
        f"{len(rows)} targets from {len(rules)} rules.",
        "",
        table_row(header),
        "|" + "|".join("-" * (width + 2) for width in widths) + "|",
    ] + [table_row(row) for row in body]

    file_path = os.path.join(OUTPUT_DIR, f"cloud_rules_{provider}.md")
    try:
        with open(file_path, "w") as file:
            file.write("\n".join(lines) + "\n")
    except IOError as e:
        logging.error(f"Failed to write the Markdown summary for {provider}.")
        raise e

    logging.info(f"Markdown summary generated: {file_path}")

def main() -> None:
    try:
        endpoints = fetch_microsoft_endpoints()
        rules = extract_rules(endpoints)
        generate_ov_file(rules, provider="microsoft")
        generate_markdown_summary(rules, provider="microsoft")
        logging.info("Done! You can now subscribe to the generated .lsrules file in Little Snitch.")
    except Exception as e:
        logging.error(f"An error occurred: {e}")

if __name__ == "__main__":
    main()
