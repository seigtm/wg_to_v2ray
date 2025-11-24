import argparse
import configparser
import zipfile
import os
import sys
from urllib.parse import quote


def parse_wg_conf(content):
    # ConfigParser expects a section header. WireGuard configs have them.
    parser = configparser.ConfigParser(strict=False, interpolation=None)

    try:
        parser.read_string(content)
    except configparser.Error as e:
        return None, f"Config parsing error: {e}"

    # Find Interface section
    interface_section = None
    for section in parser.sections():
        if section.lower() == "interface":
            interface_section = parser[section]
            break

    if interface_section is None:
        return None, "No [Interface] section found"

    # Find Peer section (take the first one if multiple)
    peer_section = None
    for section in parser.sections():
        if section.lower() == "peer":
            peer_section = parser[section]
            break

    if peer_section is None:
        return None, "No [Peer] section found"

    # Extract fields (keys are lowercase in parser by default)
    private_key = interface_section.get("privatekey")
    address = interface_section.get("address")
    mtu = interface_section.get("mtu")

    public_key = peer_section.get("publickey")
    endpoint = peer_section.get("endpoint")

    if not private_key:
        return None, "Missing PrivateKey in [Interface]"
    if not public_key:
        return None, "Missing PublicKey in [Peer]"
    if not endpoint:
        return None, "Missing Endpoint in [Peer]"

    # Parse Endpoint
    if ":" in endpoint:
        # Check if last colon is after last bracket (for IPv6 [::1]:51820)
        if endpoint.rfind(":") > endpoint.rfind("]"):
            host_part, port_part = endpoint.rsplit(":", 1)
        else:
            host_part = endpoint
            port_part = "51820"
    else:
        host_part = endpoint
        port_part = "51820"

    # Build URL
    # wireguard://{SECRET-KEY}@{IP}:{PORT}/?publickey={PEER-PUBKEY}&address={ALLOWED-IP}&mtu={MTU}

    # Encode components
    # PrivateKey needs encoding because '/' is not safe in userinfo
    safe_private_key = quote(private_key, safe="")

    # Query params
    params = []
    params.append(f"publickey={quote(public_key, safe='')}")
    if address:
        # Normalize address to ensure CIDR (v2rayN expects /32 or /128 if missing)
        normalized_addrs = []
        for addr in address.split(","):
            addr = addr.strip()
            if "/" not in addr:
                if ":" in addr:
                    addr = f"{addr}/128"
                else:
                    addr = f"{addr}/32"
            normalized_addrs.append(addr)
        address = ",".join(normalized_addrs)

        # Address might contain commas and slashes (CIDR), which are usually fine in query values
        # but let's encode safely. v2rayN likely expects encoded values
        params.append(f"address={quote(address, safe='/,')}")
    if mtu:
        params.append(f"mtu={quote(mtu, safe='')}")

    query_string = "&".join(params)

    # Construct URI
    uri = f"wireguard://{safe_private_key}@{host_part}:{port_part}/?{query_string}"

    return uri, None


def process_file(filepath):
    results = []
    if filepath.lower().endswith(".zip"):
        try:
            with zipfile.ZipFile(filepath, "r") as z:
                for filename in z.namelist():
                    if filename.lower().endswith(".conf"):
                        with z.open(filename) as f:
                            content = f.read().decode("utf-8")
                            uri, error = parse_wg_conf(content)
                            if uri:
                                # Use filename as name (remove extension)
                                name = os.path.splitext(os.path.basename(filename))[0]
                                # Append name as fragment
                                full_uri = f"{uri}#{quote(name)}"
                                results.append((filename, full_uri))
                            else:
                                print(
                                    f"Error processing {filename} in {filepath}: {error}",
                                    file=sys.stderr,
                                )
        except Exception as e:
            print(f"Error reading zip file {filepath}: {e}", file=sys.stderr)
    elif filepath.lower().endswith(".conf"):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
                uri, error = parse_wg_conf(content)
                if uri:
                    name = os.path.splitext(os.path.basename(filepath))[0]
                    full_uri = f"{uri}#{quote(name)}"
                    results.append((os.path.basename(filepath), full_uri))
                else:
                    print(f"Error processing {filepath}: {error}", file=sys.stderr)
        except Exception as e:
            print(f"Error reading file {filepath}: {e}", file=sys.stderr)
    else:
        print(f"Skipping unsupported file type: {filepath}", file=sys.stderr)

    return results


def main():
    parser = argparse.ArgumentParser(
        description="Convert WireGuard conf files to v2rayN links."
    )
    parser.add_argument("files", nargs="+", help="Path to .conf files or .zip archives")
    args = parser.parse_args()

    for file_path in args.files:
        if not os.path.exists(file_path):
            print(f"File not found: {file_path}", file=sys.stderr)
            continue

        links = process_file(file_path)
        for name, link in links:
            print(link)


if __name__ == "__main__":
    main()
