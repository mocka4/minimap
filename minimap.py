#!/usr/bin/env python3
"""
Minimap - Lightweight CLI port scanner & banner grabber (Nmap-inspired)
Custom recon tool by Billy - Johannesburg built 💀🇿🇦

Usage:
  python minimap.py TARGET [OPTIONS]

Examples:
  python minimap.py 192.168.1.1 --banner -p 80,443,22 -v
  python minimap.py 192.168.1.0/24 --json -o results.json --threads 150
  python minimap.py scanme.nmap.org --verbose --banner --json
"""

import argparse
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import sys
import time
import json
from datetime import datetime

try:
    from pyfiglet import Figlet
    BANNER_AVAILABLE = True
except ImportError:
    BANNER_AVAILABLE = False

# ────────────────────────────────────────────────
# Colors
# ────────────────────────────────────────────────
class Colors:
    GREEN  = '\033[92m'
    YELLOW = '\033[93m'
    RED    = '\033[91m'
    BLUE   = '\033[94m'
    CYAN   = '\033[96m'
    BOLD   = '\033[1m'
    END    = '\033[0m'

# ────────────────────────────────────────────────
# Common ports + service names
# ────────────────────────────────────────────────
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS/TCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB/Microsoft DS", 1433: "MSSQL", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",  # Add more as needed
}

def print_banner():
    if BANNER_AVAILABLE:
        f = Figlet(font='slant')
        print(f"{Colors.CYAN}{Colors.BOLD}")
        print(f.renderText("MINIMAP"))
        print(f"{Colors.END}")
        print(f"  {Colors.YELLOW}Lightweight Recon • Billy's Custom Build • 2026{Colors.END}\n")
    else:
        print(f"{Colors.CYAN}{Colors.BOLD}MINIMAP - Lightweight Port Scanner{Colors.END}")
        print(f"  {Colors.YELLOW}Custom Pentest Tool - Johannesburg Vibes 🇿🇦{Colors.END}\n")

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Minimap - Custom lightweight port scanner & banner grabber",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("target", help="Target IP, hostname, or CIDR (e.g. 192.168.1.1 / scanme.nmap.org / 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", help="Ports: comma list or range (e.g. 80,443 or 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Max concurrent threads (default: 100)")
    parser.add_argument("--banner", action="store_true", help="Grab service banners/version info")
    parser.add_argument("-o", "--output", help="Save results to file (txt or json if --json)")
    parser.add_argument("--json", action="store_true", help="Output/save in JSON format")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output (show closed ports, progress)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout seconds (default: 1.0)")
    return parser.parse_args()

def get_ports(args):
    if args.ports:
        if '-' in args.ports:
            start, end = map(int, args.ports.split('-'))
            return range(start, end + 1)
        else:
            return [int(p.strip()) for p in args.ports.split(',')]
    return COMMON_PORTS

def get_service_name(port):
    return SERVICE_NAMES.get(port, "unknown")

def scan_port(ip: str, port: int, timeout: float, grab_banner: bool, verbose: bool):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))

        if result == 0:
            banner = ""
            if grab_banner:
                try:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    data = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    if data:
                        banner = data.splitlines()[0][:100]
                    else:
                        sock.send(b"\r\n")
                        data = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                        if data:
                            banner = data.splitlines()[0][:100]
                except:
                    banner = "(banner failed)"
            sock.close()
            return port, "open", banner
        else:
            sock.close()
            return port, "closed", None
    except Exception:
        return port, "error", None

def scan_host(ip: str, ports, max_threads: int, timeout: float, grab_banner: bool, verbose: bool, results: dict):
    print(f"{Colors.YELLOW}[*] Scanning {ip} ({len(ports)} ports){Colors.END}")
    
    open_ports = []
    closed_count = 0
    total = len(ports)
    scanned = 0

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {
            executor.submit(scan_port, str(ip), port, timeout, grab_banner, verbose): port
            for port in ports
        }

        for future in as_completed(futures):
            port, status, banner = future.result()
            scanned += 1

            service = get_service_name(port)

            if status == "open":
                banner_str = f" → {Colors.CYAN}{banner}{Colors.END}" if banner else ""
                print(f"  {Colors.BOLD}Port {port:<6}{Colors.END} {Colors.GREEN}OPEN{Colors.END}   {service:<12}{banner_str}")
                open_ports.append({"port": port, "status": "open", "service": service, "banner": banner or ""})
            elif verbose:
                print(f"  Port {port:<6} {Colors.RED}closed{Colors.END}   {service:<12}")
                closed_count += 1

            # Simple progress
            if verbose and scanned % max(10, total // 10) == 0:
                print(f"  {Colors.BLUE}[Progress] {scanned}/{total} ports scanned{Colors.END}")

    if open_ports:
        results[str(ip)] = open_ports
    else:
        print(f"  {Colors.RED}No open ports found on {ip}{Colors.END}")

    if verbose:
        print(f"  {Colors.YELLOW}Summary for {ip}: {len(open_ports)} open, {closed_count} closed shown{Colors.END}\n")

def save_results(results: dict, filename: str, target: str, json_format: bool):
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    if json_format:
        data = {
            "tool": "Minimap",
            "target": target,
            "scan_time": scan_time,
            "hosts": results
        }
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        print(f"{Colors.GREEN}[+] JSON results saved to {filename}{Colors.END}")
    else:
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(f"Minimap Scan Report\n")
            f.write(f"Target: {target}\n")
            f.write(f"Date:   {scan_time}\n\n")
            for ip, ports_info in results.items():
                f.write(f"{ip}:\n")
                for info in ports_info:
                    banner = f"  {info['banner']}" if info['banner'] else ""
                    f.write(f"  {info['port']} open    {info['service']} {banner}\n")
                f.write("\n")
        print(f"{Colors.GREEN}[+] Text results saved to {filename}{Colors.END}")

def main():
    print_banner()
    
    args = parse_arguments()
    start_time = time.time()

    print(f"{Colors.BLUE}{Colors.BOLD}Target :{Colors.END} {args.target}")
    print(f"{Colors.BLUE}{Colors.BOLD}Threads:{Colors.END} {args.threads} | Timeout: {args.timeout}s")
    print(f"{Colors.BLUE}{Colors.BOLD}Banner :{Colors.END} {'Yes' if args.banner else 'No'} | Verbose: {'Yes' if args.verbose else 'No'} | JSON: {'Yes' if args.json else 'No'}")
    print("-" * 70 + "\n")

    try:
        network = ipaddress.ip_network(args.target, strict=False)
        hosts = list(network.hosts()) if network.num_addresses > 1 else [network.network_address]
    except ValueError:
        hosts = [args.target]  # hostname or single IP

    ports = get_ports(args)
    print(f"Scanning {len(ports)} ports across {len(hosts)} target(s)...\n")

    results = {}
    for host in hosts:
        scan_host(str(host), ports, args.threads, args.timeout, args.banner, args.verbose, results)

    elapsed = time.time() - start_time
    print(f"\n{Colors.GREEN}{Colors.BOLD}Scan finished in {elapsed:.2f} seconds{Colors.END}")

    if args.output and results:
        filename = args.output
        if args.json and not filename.lower().endswith('.json'):
            filename = filename.rsplit('.', 1)[0] + '.json'
        save_results(results, filename, args.target, args.json)
    elif args.json and results:
        # Print JSON to stdout if no file
        print(json.dumps({
            "tool": "Minimap",
            "target": args.target,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "hosts": results
        }, indent=2))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Colors.RED}[!] Scan aborted by user.{Colors.END}")
        sys.exit(1)
    except Exception as e:
        print(f"{Colors.RED}[!] Error: {e}{Colors.END}")
        sys.exit(1)