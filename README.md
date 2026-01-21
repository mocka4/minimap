# Minimap

**Lightweight CLI port scanner & banner grabber**  
Nmap-inspired, single-file, zero bloat — built in Johannesburg 🇿🇦


## Why Minimap?

I wanted a fast, portable recon tool that runs anywhere — no dependencies mess, no installation headaches.  
Just clone and scan. Perfect for CTFs, quick external checks, local networks, or when you're on a locked-down box.

## Features

- Single-file Python script (Python 3.8+)
- Threaded scanning (adjustable concurrency)
- Custom ports or default top 20
- Banner grabbing (HTTP, SSH, SMTP, etc.)
- Service name lookup (SSH, HTTP, SMB, MySQL…)
- Verbose mode with live progress
- JSON or plain text output
- Colorful terminal + pyfiglet banner (optional)

## Quick Start

```bash
git clone https://github.com/mocka4/minimap.git
cd minimap

# Optional: fancy banner
pip install pyfiglet

# Scan example
python minimap.py scanme.nmap.org --banner -v

# Save JSON results
python minimap.py 192.168.1.0/24 -t 150 --json -o subnet.json

See all commands → run python minimap.py --help
